use std::collections::HashSet;

use crate::canonical::CanonicalModel;
use crate::domain::ValidationIssue;

pub fn validate_model(model: &CanonicalModel) -> Vec<ValidationIssue> {
    let mut issues = Vec::new();
    let mut ids = HashSet::new();

    for el in &model.elements {
        if !ids.insert(format!("el:{}", el.id)) {
            issues.push(issue(
                "error",
                "DUPLICATE_ID",
                format!("Duplicate element id {}", el.id),
                Some(&el.id),
            ));
        }
        if el.name.trim().is_empty() {
            issues.push(issue(
                "error",
                "MISSING_NAME",
                format!("Element {} has no name", el.id),
                Some(&el.id),
            ));
        }
        let exposed = el
            .properties
            .get("internet_exposed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if exposed && el.properties.get("authentication").is_none() {
            issues.push(issue(
                "warning",
                "EXPOSED_WITHOUT_AUTH_METADATA",
                format!(
                    "{} is internet exposed but authentication metadata is missing",
                    el.name
                ),
                Some(&el.id),
            ));
        }
    }

    let element_ids: HashSet<&str> = model.elements.iter().map(|e| e.id.as_str()).collect();
    for flow in &model.flows {
        if !ids.insert(format!("flow:{}", flow.id)) {
            issues.push(issue(
                "error",
                "DUPLICATE_ID",
                format!("Duplicate flow id {}", flow.id),
                Some(&flow.id),
            ));
        }
        if !element_ids.contains(flow.source_id.as_str()) {
            issues.push(issue(
                "error",
                "DANGLING_FLOW",
                format!("Flow {} source {} does not exist", flow.id, flow.source_id),
                Some(&flow.id),
            ));
        }
        if !element_ids.contains(flow.target_id.as_str()) {
            issues.push(issue(
                "error",
                "DANGLING_FLOW",
                format!("Flow {} target {} does not exist", flow.id, flow.target_id),
                Some(&flow.id),
            ));
        }
        if flow.source_id == flow.target_id {
            issues.push(issue(
                "warning",
                "SELF_FLOW",
                format!("Flow {} has the same source and target", flow.id),
                Some(&flow.id),
            ));
        }
        if flow.protocol.as_deref().unwrap_or("").trim().is_empty() {
            issues.push(issue(
                "warning",
                "MISSING_PROTOCOL",
                format!("Flow {} is missing a protocol", flow.id),
                Some(&flow.id),
            ));
        }
    }

    let all_boundary_ids: HashSet<&str> = model.boundaries.iter().map(|b| b.id.as_str()).collect();
    let mut seen_boundaries = HashSet::new();
    for boundary in &model.boundaries {
        if !seen_boundaries.insert(boundary.id.as_str()) {
            issues.push(issue(
                "error",
                "DUPLICATE_ID",
                format!("Duplicate boundary id {}", boundary.id),
                Some(&boundary.id),
            ));
        }
        if let Some(parent) = boundary
            .parent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if parent == boundary.id {
                issues.push(issue(
                    "error",
                    "BOUNDARY_CYCLE",
                    format!("Boundary {} parent is itself", boundary.id),
                    Some(&boundary.id),
                ));
            } else if !all_boundary_ids.contains(parent) {
                issues.push(issue(
                    "error",
                    "BOUNDARY_PARENT_MISSING",
                    format!("Boundary {} parent {parent} does not exist", boundary.id),
                    Some(&boundary.id),
                ));
            } else if parent_chain_cycles(model, &boundary.id) {
                issues.push(issue(
                    "error",
                    "BOUNDARY_CYCLE",
                    format!("Boundary {} parent chain cycles", boundary.id),
                    Some(&boundary.id),
                ));
            }
        }
        for member_id in &boundary.member_ids {
            if !element_ids.contains(member_id.as_str()) {
                issues.push(issue(
                    "error",
                    "BOUNDARY_MEMBER_MISSING",
                    format!(
                        "Boundary {} member {} does not exist",
                        boundary.id, member_id
                    ),
                    Some(&boundary.id),
                ));
            }
        }
    }

    for el in &model.elements {
        for bid in &el.boundary_ids {
            if !all_boundary_ids.contains(bid.as_str()) {
                issues.push(issue(
                    "error",
                    "UNKNOWN_BOUNDARY",
                    format!("Element {} references missing boundary {bid}", el.id),
                    Some(&el.id),
                ));
            }
        }
    }

    issues
}

fn parent_chain_cycles(model: &CanonicalModel, start: &str) -> bool {
    let mut seen = HashSet::new();
    let mut current = Some(start);
    while let Some(id) = current {
        if !seen.insert(id) {
            return true;
        }
        current = model
            .boundaries
            .iter()
            .find(|b| b.id == id)
            .and_then(|b| b.parent_id.as_deref());
    }
    false
}

pub fn has_errors(issues: &[ValidationIssue]) -> bool {
    issues.iter().any(|i| i.level == "error")
}

fn issue(level: &str, code: &str, message: String, path: Option<&str>) -> ValidationIssue {
    ValidationIssue {
        level: level.into(),
        code: code.into(),
        message,
        path: path.map(str::to_string),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_model_has_no_errors() {
        let model =
            CanonicalModel::from_yaml(include_str!("../../examples/example-threat-model.yaml"))
                .unwrap();
        let issues = validate_model(&model);
        assert!(!has_errors(&issues), "{issues:?}");
    }

    #[test]
    fn dangling_flow_is_an_error() {
        let mut model =
            CanonicalModel::from_yaml(include_str!("../../examples/example-threat-model.yaml"))
                .unwrap();
        model.flows[0].target_id = "missing".into();
        let issues = validate_model(&model);
        assert!(issues.iter().any(|i| i.code == "DANGLING_FLOW"));
        assert!(has_errors(&issues));
    }

    #[test]
    fn boundary_inconsistency_is_an_error() {
        let mut model =
            CanonicalModel::from_yaml(include_str!("../../examples/example-threat-model.yaml"))
                .unwrap();
        model.boundaries[0].parent_id = Some("no-such-zone".into());
        model.boundaries[0].member_ids.push("ghost".into());
        model.elements[0].boundary_ids.push("also-missing".into());
        let issues = validate_model(&model);
        assert!(
            issues.iter().any(|i| i.code == "BOUNDARY_PARENT_MISSING"),
            "{issues:?}"
        );
        assert!(
            issues.iter().any(|i| i.code == "BOUNDARY_MEMBER_MISSING"),
            "{issues:?}"
        );
        assert!(
            issues.iter().any(|i| i.code == "UNKNOWN_BOUNDARY"),
            "{issues:?}"
        );
        assert!(has_errors(&issues));
    }

    #[test]
    fn boundary_parent_cycle_is_an_error() {
        let mut model =
            CanonicalModel::from_yaml(include_str!("../../examples/example-threat-model.yaml"))
                .unwrap();
        let mut child = model.boundaries[0].clone();
        child.id = "child-zone".into();
        child.parent_id = Some("production-boundary".into());
        model.boundaries[0].parent_id = Some("child-zone".into());
        model.boundaries.push(child);
        let issues = validate_model(&model);
        assert!(
            issues.iter().any(|i| i.code == "BOUNDARY_CYCLE"),
            "{issues:?}"
        );
        assert!(has_errors(&issues));
    }
}
