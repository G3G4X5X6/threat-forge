use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const MAX_RESULTS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarifHit {
    pub rule_id: String,
    pub title: String,
    pub message: String,
    pub severity: String,
    pub tool: String,
    pub uri: Option<String>,
    pub start_line: Option<i64>,
    pub location_hint: Option<String>,
    pub fingerprint: String,
}

pub fn parse_sarif(raw: &str) -> Result<Vec<SarifHit>, String> {
    let value: Value =
        serde_json::from_str(raw.trim()).map_err(|e| format!("invalid SARIF JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "SARIF payload must be an object".to_string())?;
    if let Some(version) = obj.get("version").and_then(Value::as_str) {
        if !version.starts_with("2.1") {
            return Err("SARIF version must be 2.1.x".into());
        }
    }
    let runs = obj
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| "SARIF runs array is required".to_string())?;
    let mut hits = Vec::new();
    for run in runs {
        let tool = run
            .pointer("/tool/driver/name")
            .and_then(Value::as_str)
            .unwrap_or("sarif")
            .trim()
            .to_string();
        let rules = run.pointer("/tool/driver/rules").and_then(Value::as_array);
        let results = run
            .get("results")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for result in results {
            if hits.len() >= MAX_RESULTS {
                return Err(format!("SARIF import is limited to {MAX_RESULTS} results"));
            }
            let rule_id = resolve_rule_id(&result, rules).unwrap_or_else(|| "unknown".into());
            let rule_title = resolve_rule_title(&result, rules, &rule_id);
            let message = result
                .pointer("/message/text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let level = result.get("level").and_then(Value::as_str);
            let loc = result
                .get("locations")
                .and_then(Value::as_array)
                .and_then(|rows| rows.first());
            let uri = loc
                .and_then(|row| row.pointer("/physicalLocation/artifactLocation/uri"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let start_line = loc
                .and_then(|row| row.pointer("/physicalLocation/region/startLine"))
                .and_then(Value::as_i64);
            let location_hint = loc
                .and_then(|row| row.get("logicalLocations").and_then(Value::as_array))
                .and_then(|rows| rows.first())
                .and_then(|row| {
                    row.get("fullyQualifiedName")
                        .or_else(|| row.get("name"))
                        .and_then(Value::as_str)
                })
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| uri.as_deref().and_then(file_stem_hint));
            let title = if rule_title == rule_id && !message.is_empty() {
                format!("{rule_id}: {message}")
            } else if rule_title != rule_id {
                format!("{rule_title} ({rule_id})")
            } else {
                rule_id.clone()
            };
            let fingerprint = fingerprint(&rule_id, uri.as_deref(), start_line, &message);
            hits.push(SarifHit {
                rule_id,
                title,
                message,
                severity: map_level(level),
                tool: if tool.is_empty() {
                    "sarif".into()
                } else {
                    tool.clone()
                },
                uri,
                start_line,
                location_hint,
                fingerprint,
            });
        }
    }
    Ok(hits)
}

pub fn fingerprint(
    rule_id: &str,
    uri: Option<&str>,
    start_line: Option<i64>,
    message: &str,
) -> String {
    let raw = format!(
        "{rule_id}|{}|{}|{message}",
        uri.unwrap_or(""),
        start_line.unwrap_or(0)
    );
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn map_level(level: Option<&str>) -> String {
    match level.unwrap_or("warning").to_ascii_lowercase().as_str() {
        "error" | "fail" => "high".into(),
        "note" | "none" | "info" => "low".into(),
        _ => "medium".into(),
    }
}

pub fn match_element<'a>(elements: &'a [(String, String)], hit: &SarifHit) -> Option<&'a str> {
    let mut needles = Vec::new();
    if let Some(hint) = hit.location_hint.as_deref() {
        let hint = hint.trim();
        if !hint.is_empty() {
            needles.push(hint.to_string());
        }
    }
    if let Some(uri) = hit.uri.as_deref() {
        if let Some(stem) = file_stem_hint(uri) {
            needles.push(stem);
        }
    }
    for needle in needles {
        let matches: Vec<&str> = elements
            .iter()
            .filter(|(id, name)| {
                id.eq_ignore_ascii_case(&needle) || name.eq_ignore_ascii_case(&needle)
            })
            .map(|(id, _)| id.as_str())
            .collect();
        if matches.len() == 1 {
            return Some(matches[0]);
        }
    }
    None
}

fn resolve_rule_id(result: &Value, rules: Option<&Vec<Value>>) -> Option<String> {
    if let Some(id) = result
        .get("ruleId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(id.to_string());
    }
    let idx = result.get("ruleIndex").and_then(Value::as_u64)? as usize;
    rules?
        .get(idx)?
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn resolve_rule_title(result: &Value, rules: Option<&Vec<Value>>, rule_id: &str) -> String {
    let from_rule = |rule: &Value| {
        rule.get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                rule.pointer("/shortDescription/text")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .map(str::to_string)
    };
    if let Some(idx) = result.get("ruleIndex").and_then(Value::as_u64) {
        if let Some(title) = rules
            .and_then(|rows| rows.get(idx as usize))
            .and_then(from_rule)
        {
            return title;
        }
    }
    if let Some(title) = rules.and_then(|rows| {
        rows.iter()
            .find(|rule| rule.get("id").and_then(Value::as_str) == Some(rule_id))
            .and_then(from_rule)
    }) {
        return title;
    }
    rule_id.to_string()
}

fn file_stem_hint(uri: &str) -> Option<String> {
    let path = uri.rsplit(['/', '\\']).next().unwrap_or(uri);
    let stem = path.rsplit_once('.').map(|(name, _)| name).unwrap_or(path);
    let stem = stem.trim();
    if stem.is_empty() {
        None
    } else {
        Some(stem.to_string())
    }
}

/// SARIF version emitted by [`render_sarif`]. [`parse_sarif`] accepts any 2.1.x.
pub const SCHEMA_VERSION: &str = "2.1.0";
const SCHEMA_URI: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
const TOOL_NAME: &str = "Threat Forge";

/// A finding flattened together with the SARIF provenance the importer stored in its evidence.
#[derive(Debug, Clone, Default)]
pub struct SarifExportFinding {
    pub title: String,
    pub severity: String,
    pub status: String,
    pub source: String,
    pub fingerprint: Option<String>,
    pub rule_id: Option<String>,
    pub message: Option<String>,
    pub tool: Option<String>,
    pub uri: Option<String>,
    pub start_line: Option<i64>,
    pub location_hint: Option<String>,
    pub element_name: Option<String>,
}

/// A finding in a terminal state is omitted so a code-scanning client closes the alert it opened
/// for it earlier. `accepted_risk` is a deliberate decision rather than a fixed issue, so it stays
/// visible but is downgraded instead of disappearing.
pub fn exports_status(status: &str) -> bool {
    !matches!(status.trim(), "resolved" | "closed")
}

/// SARIF level for a finding. Accepted risk never fails a build.
pub fn export_level(severity: &str, status: &str) -> &'static str {
    if status.trim() == "accepted_risk" {
        return "note";
    }
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "high" => "error",
        "low" | "info" => "note",
        _ => "warning",
    }
}

/// Render findings as a SARIF 2.1.0 log.
///
/// The emitted `ruleId`, `message.text`, `uri` and `startLine` are the values the importer hashed
/// into `findings.fingerprint`, so re-importing this document matches the existing rows instead of
/// duplicating them.
pub fn render_sarif(findings: &[SarifExportFinding], tool_version: &str) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut rule_index: Vec<(String, usize)> = Vec::new();
    let mut results: Vec<Value> = Vec::new();

    for finding in findings.iter().filter(|row| exports_status(&row.status)) {
        let rule_id = finding
            .rule_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .unwrap_or_else(|| {
                if finding.source.trim().is_empty() {
                    "threat-forge"
                } else {
                    finding.source.as_str()
                }
            })
            .to_string();
        let message = finding
            .message
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .unwrap_or(finding.title.as_str())
            .to_string();
        let level = export_level(&finding.severity, &finding.status);

        let index = match rule_index.iter().find(|(id, _)| id == &rule_id) {
            Some((_, index)) => *index,
            None => {
                let index = rules.len();
                rules.push(json!({
                    "id": rule_id.clone(),
                    "name": rule_id.clone(),
                    "shortDescription": { "text": finding.title },
                    "defaultConfiguration": { "level": level },
                    "properties": {
                        "severity": finding.severity,
                        "tool": finding.tool,
                    },
                }));
                rule_index.push((rule_id.clone(), index));
                index
            }
        };

        let fingerprint = finding
            .fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                fingerprint(
                    &rule_id,
                    finding.uri.as_deref(),
                    finding.start_line,
                    &message,
                )
            });

        let mut result = json!({
            "ruleId": rule_id,
            "ruleIndex": index,
            "level": level,
            "message": { "text": message },
            "partialFingerprints": { "threatForgeFinding/v1": fingerprint },
            "properties": {
                "status": finding.status,
                "severity": finding.severity,
                "source": finding.source,
            },
        });
        if let Some(element) = non_empty(finding.element_name.as_deref()) {
            result["properties"]["elementName"] = json!(element);
        }
        if let Some(tool) = non_empty(finding.tool.as_deref()) {
            result["properties"]["importedTool"] = json!(tool);
        }
        if finding.uri.is_some() || finding.start_line.is_some() || finding.location_hint.is_some()
        {
            let mut physical = json!({});
            if let Some(uri) = non_empty(finding.uri.as_deref()) {
                physical["artifactLocation"] = json!({ "uri": uri });
            }
            if let Some(line) = finding.start_line {
                physical["region"] = json!({ "startLine": line });
            }
            let mut location = json!({ "physicalLocation": physical });
            if let Some(hint) = non_empty(finding.location_hint.as_deref()) {
                location["logicalLocations"] = json!([{ "fullyQualifiedName": hint }]);
            }
            result["locations"] = json!([location]);
        }
        results.push(result);
    }

    json!({
        "$schema": SCHEMA_URI,
        "version": SCHEMA_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": tool_version,
                    "rules": rules,
                }
            },
            "results": results,
        }]
    })
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|text| !text.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"{
      "version": "2.1.0",
      "runs": [{
        "tool": { "driver": { "name": "CodeQL" } },
        "results": [{
          "ruleId": "js/sql-injection",
          "level": "error",
          "message": { "text": "Query built from user input." },
          "locations": [{
            "physicalLocation": {
              "artifactLocation": { "uri": "src/api.ts" },
              "region": { "startLine": 42 }
            },
            "logicalLocations": [{ "fullyQualifiedName": "API Service" }]
          }]
        }]
      }]
    }"#;

    #[test]
    fn parses_sarif_21_result_without_inventing_a_threat() {
        let hits = parse_sarif(MIN).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "js/sql-injection");
        assert_eq!(hits[0].severity, "high");
        assert_eq!(hits[0].tool, "CodeQL");
        assert_eq!(hits[0].uri.as_deref(), Some("src/api.ts"));
        assert_eq!(hits[0].start_line, Some(42));
        assert_eq!(hits[0].location_hint.as_deref(), Some("API Service"));
        assert_eq!(hits[0].message, "Query built from user input.");
        assert_eq!(
            hits[0].fingerprint,
            fingerprint(
                "js/sql-injection",
                Some("src/api.ts"),
                Some(42),
                "Query built from user input."
            )
        );
    }

    #[test]
    fn rejects_non_object_payload() {
        assert!(parse_sarif("[]").is_err());
        assert!(parse_sarif("not-json").is_err());
    }

    #[test]
    fn empty_runs_yield_no_hits() {
        let hits = parse_sarif(r#"{"version":"2.1.0","runs":[]}"#).unwrap();
        assert!(hits.is_empty());
    }

    #[test]
    fn matches_unique_element_by_name() {
        let hit = parse_sarif(MIN).unwrap().pop().unwrap();
        let elements = vec![
            ("internet".into(), "Internet User".into()),
            ("api".into(), "API Service".into()),
        ];
        assert_eq!(match_element(&elements, &hit), Some("api"));
    }

    #[test]
    fn export_round_trips_so_a_reimport_dedupes() {
        let hit = parse_sarif(MIN).unwrap().pop().unwrap();
        let doc = render_sarif(
            &[SarifExportFinding {
                title: hit.title.clone(),
                severity: hit.severity.clone(),
                status: "open".into(),
                source: "sarif".into(),
                fingerprint: Some(hit.fingerprint.clone()),
                rule_id: Some(hit.rule_id.clone()),
                message: Some(hit.message.clone()),
                tool: Some(hit.tool.clone()),
                uri: hit.uri.clone(),
                start_line: hit.start_line,
                location_hint: hit.location_hint.clone(),
                element_name: None,
            }],
            "1.0.0",
        );
        assert_eq!(doc["version"], SCHEMA_VERSION);

        let reimported = parse_sarif(&doc.to_string()).unwrap();
        assert_eq!(reimported.len(), 1);
        // An identical fingerprint is what makes the importer skip the row instead of duplicating.
        assert_eq!(reimported[0].fingerprint, hit.fingerprint);
        assert_eq!(reimported[0].rule_id, hit.rule_id);
        assert_eq!(reimported[0].severity, hit.severity);
        assert_eq!(reimported[0].uri, hit.uri);
        assert_eq!(reimported[0].start_line, hit.start_line);
    }

    #[test]
    fn export_omits_terminal_findings_and_downgrades_accepted_risk() {
        let base = SarifExportFinding {
            title: "Exposed store".into(),
            severity: "high".into(),
            ..Default::default()
        };
        let rows = [
            ("open", 0usize),
            ("in_progress", 1),
            ("accepted_risk", 2),
            ("resolved", 3),
            ("closed", 4),
        ]
        .into_iter()
        .map(|(status, _)| SarifExportFinding {
            status: status.into(),
            ..base.clone()
        })
        .collect::<Vec<_>>();

        let doc = render_sarif(&rows, "1.0.0");
        let results = doc["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 3, "{doc}");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["level"], "error");
        assert_eq!(
            results[2]["level"], "note",
            "accepted risk is a decision, not a build failure"
        );
        assert!(!doc.to_string().contains("resolved"), "{doc}");
    }

    #[test]
    fn export_shares_one_rule_entry_and_derives_missing_fingerprints() {
        let rows = [
            SarifExportFinding {
                title: "first".into(),
                severity: "high".into(),
                status: "open".into(),
                rule_id: Some("r1".into()),
                ..Default::default()
            },
            SarifExportFinding {
                title: "second".into(),
                severity: "low".into(),
                status: "open".into(),
                rule_id: Some("r1".into()),
                ..Default::default()
            },
        ];
        let doc = render_sarif(&rows, "2.5.0");
        assert_eq!(
            doc["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(doc["runs"][0]["tool"]["driver"]["version"], "2.5.0");
        let results = doc["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results[1]["ruleIndex"], 0);
        // Derived the same way the importer derives it, so a later round trip still dedupes.
        assert_eq!(
            results[1]["partialFingerprints"]["threatForgeFinding/v1"],
            fingerprint("r1", None, None, "second")
        );
    }

    #[test]
    fn export_level_maps_severity_and_accepted_risk() {
        assert_eq!(export_level("critical", "open"), "error");
        assert_eq!(export_level("high", "open"), "error");
        assert_eq!(export_level("medium", "open"), "warning");
        assert_eq!(export_level("low", "open"), "note");
        assert_eq!(export_level("high", "accepted_risk"), "note");
        assert!(exports_status("open"));
        assert!(!exports_status("resolved"));
        assert!(!exports_status("closed"));
    }
}
