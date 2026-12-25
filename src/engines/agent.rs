use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use utoipa::ToSchema;

use crate::canonical::CanonicalModel;
use crate::engines::{self, attack_path, code_assist};

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentToolCall {
    pub name: String,
    pub input: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentToolResult {
    pub name: String,
    pub ok: bool,
    pub output: Value,
    /// Stable citations the UI can deep-link (element ids, rule ids, path ids).
    pub citations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AgentTurnResult {
    pub reply: String,
    pub tool_results: Vec<AgentToolResult>,
    pub mode: String,
}

/// Local, deterministic agent: maps natural-ish intents onto engine tools.
/// Never invents Evidence or accepts Threat Candidates.
pub fn local_agent_turn(
    model: &CanonicalModel,
    message: &str,
    code_blob: Option<&str>,
) -> AgentTurnResult {
    let lower = message.to_ascii_lowercase();
    let mut tools: Vec<&str> = Vec::new();
    if lower.contains("valid") {
        tools.push("validate");
    }
    if lower.contains("analy") || lower.contains("rule") || lower.contains("candidate") {
        tools.push("analyze_summary");
    }
    if lower.contains("path") || lower.contains("attack") || lower.contains("att&ck") {
        tools.push("attack_paths");
    }
    if lower.contains("cover") {
        tools.push("coverage_summary");
    }
    if lower.contains("openapi")
        || lower.contains("dockerfile")
        || lower.contains("kubernetes")
        || lower.contains("k8s")
        || lower.contains("code")
        || code_blob.is_some()
    {
        tools.push("code_draft_preview");
    }
    if tools.is_empty() {
        tools.extend(["validate", "attack_paths", "analyze_summary"]);
    }

    let mut results = Vec::new();
    for name in tools {
        results.push(run_tool(name, model, code_blob));
    }

    let reply = compose_reply(&results);
    AgentTurnResult {
        reply,
        tool_results: results,
        mode: "local".into(),
    }
}

fn run_tool(name: &str, model: &CanonicalModel, code_blob: Option<&str>) -> AgentToolResult {
    match name {
        "validate" => {
            let issues = engines::validate(model);
            let errors = issues
                .iter()
                .filter(|i| i.level.eq_ignore_ascii_case("error"))
                .count();
            let citations: Vec<String> = issues.iter().filter_map(|i| i.path.clone()).collect();
            AgentToolResult {
                name: name.into(),
                ok: true,
                output: json!({
                    "issue_count": issues.len(),
                    "error_count": errors,
                    "issues": issues.iter().take(20).collect::<Vec<_>>(),
                }),
                citations,
            }
        }
        "analyze_summary" => match engines::analyze(model, None) {
            Ok(hits) => {
                let citations: Vec<String> = hits
                    .iter()
                    .map(|h| h.rule_id.clone())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect();
                AgentToolResult {
                    name: name.into(),
                    ok: true,
                    output: json!({
                        "candidate_hits": hits.len(),
                        "rule_ids": citations,
                        "sample": hits.iter().take(10).map(|h| json!({
                            "rule_id": h.rule_id,
                            "title": h.title,
                            "element_ids": h.affected_element_ids,
                        })).collect::<Vec<_>>(),
                    }),
                    citations,
                }
            }
            Err(err) => AgentToolResult {
                name: name.into(),
                ok: false,
                output: json!({ "error": err }),
                citations: vec![],
            },
        },
        "attack_paths" => {
            let report = attack_path::reason_attack_paths(model, 25);
            let citations: Vec<String> = report.paths.iter().map(|p| p.id.clone()).collect();
            AgentToolResult {
                name: name.into(),
                ok: true,
                output: json!(report),
                citations,
            }
        }
        "coverage_summary" => {
            // Lightweight: path technique union as a stand-in when catalog rollup needs DB.
            let report = attack_path::reason_attack_paths(model, 25);
            let mut techniques = Vec::new();
            for path in &report.paths {
                for key in &path.technique_keys {
                    if !techniques.contains(key) {
                        techniques.push(key.clone());
                    }
                }
            }
            AgentToolResult {
                name: name.into(),
                ok: true,
                output: json!({
                    "path_count": report.paths.len(),
                    "technique_keys": techniques,
                }),
                citations: techniques,
            }
        }
        "code_draft_preview" => {
            let Some(blob) = code_blob else {
                return AgentToolResult {
                    name: name.into(),
                    ok: false,
                    output: json!({
                        "error": "provide code_blob (OpenAPI, Dockerfile, or Kubernetes YAML) to preview a draft"
                    }),
                    citations: vec![],
                };
            };
            match code_assist::preview_code_assist(blob) {
                Ok(preview) => {
                    let citations = preview
                        .get("element_ids")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    AgentToolResult {
                        name: name.into(),
                        ok: true,
                        output: preview,
                        citations,
                    }
                }
                Err(err) => AgentToolResult {
                    name: name.into(),
                    ok: false,
                    output: json!({ "error": err }),
                    citations: vec![],
                },
            }
        }
        other => AgentToolResult {
            name: other.into(),
            ok: false,
            output: json!({ "error": format!("unknown tool: {other}") }),
            citations: vec![],
        },
    }
}

fn compose_reply(results: &[AgentToolResult]) -> String {
    let mut parts = vec![
        "Local agent (deterministic tools only). I will not invent Evidence or accept Threat Candidates."
            .to_string(),
    ];
    for result in results {
        if !result.ok {
            parts.push(format!("• {} failed: {}", result.name, result.output));
            continue;
        }
        match result.name.as_str() {
            "validate" => parts.push(format!(
                "• validate: {} issues ({} errors). Citations: {}",
                result.output["issue_count"],
                result.output["error_count"],
                result.citations.join(", ")
            )),
            "analyze_summary" => parts.push(format!(
                "• analyze_summary: {} candidate hits from rules [{}]",
                result.output["candidate_hits"],
                result.citations.join(", ")
            )),
            "attack_paths" => parts.push(format!(
                "• attack_paths: {} paths reasoned. Path ids: {}",
                result.output["paths"]
                    .as_array()
                    .map(|a| a.len())
                    .unwrap_or(0),
                result.citations.join(", ")
            )),
            "coverage_summary" => parts.push(format!(
                "• coverage_summary: techniques on paths: {}",
                result.citations.join(", ")
            )),
            "code_draft_preview" => parts.push(format!(
                "• code_draft_preview: format={:?} elements={} flows={}",
                result.output.get("format"),
                result.output.get("elements").unwrap_or(&json!(null)),
                result.output.get("flows").unwrap_or(&json!(null))
            )),
            other => parts.push(format!("• {other}: ok")),
        }
    }
    parts.push(
        "Next step: review Attack paths / import draft in the UI, then run Analyze and accept candidates manually."
            .into(),
    );
    parts.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_turn_runs_validate_and_paths() {
        let model =
            CanonicalModel::from_yaml(include_str!("../../examples/example-threat-model.yaml"))
                .unwrap();
        let turn = local_agent_turn(&model, "show attack paths and validate", None);
        assert_eq!(turn.mode, "local");
        assert!(turn
            .tool_results
            .iter()
            .any(|t| t.name == "validate" && t.ok));
        assert!(turn
            .tool_results
            .iter()
            .any(|t| t.name == "attack_paths" && t.ok));
        assert!(turn.reply.contains("deterministic"));
    }

    #[test]
    fn code_preview_tool_needs_blob() {
        let model =
            CanonicalModel::from_yaml(include_str!("../../examples/example-threat-model.yaml"))
                .unwrap();
        let turn = local_agent_turn(&model, "preview this openapi", None);
        let preview = turn
            .tool_results
            .iter()
            .find(|t| t.name == "code_draft_preview")
            .unwrap();
        assert!(!preview.ok);
    }
}
