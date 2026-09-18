use serde_json::Value;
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
}
