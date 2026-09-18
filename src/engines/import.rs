use crate::canonical::CanonicalModel;

pub fn parse_import(text: &str) -> Result<(CanonicalModel, &'static str), String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("import content is required".into());
    }
    if trimmed.starts_with("%PDF") {
        return Err("PDF import is deferred".into());
    }
    if let Some(inner) = fenced_block(trimmed) {
        return parse_canonical(&inner, "markdown");
    }
    if looks_like_html(trimmed) {
        let Some(inner) = html_pre_block(trimmed) else {
            return Err(
                "HTML import requires a <pre> or <code> block containing canonical JSON or YAML"
                    .into(),
            );
        };
        return parse_canonical(&inner, "html");
    }
    if trimmed.starts_with('{') {
        return parse_canonical(trimmed, "json");
    }
    parse_canonical(trimmed, "yaml")
}

fn looks_like_html(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.starts_with("<!doctype") || lower.starts_with("<html") || lower.contains("<pre")
}

fn fenced_block(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'`' && bytes[i + 1] == b'`' && bytes[i + 2] == b'`' {
            let after = i + 3;
            let rest = &text[after..];
            let nl = rest.find('\n')?;
            let lang = rest[..nl].trim().to_ascii_lowercase();
            if lang.is_empty() || matches!(lang.as_str(), "yaml" | "yml" | "json") {
                let body = &rest[nl + 1..];
                let end = body.find("```")?;
                return Some(body[..end].trim().to_string());
            }
            i = after;
            continue;
        }
        i += 1;
    }
    None
}

fn html_pre_block(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start_tag = lower.find("<pre").or_else(|| lower.find("<code"))?;
    let gt = text[start_tag..].find('>')?;
    let inner_start = start_tag + gt + 1;
    let close = lower[inner_start..]
        .find("</pre>")
        .or_else(|| lower[inner_start..].find("</code>"))?;
    Some(unescape_html(text[inner_start..inner_start + close].trim()))
}

fn unescape_html(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn parse_canonical(
    text: &str,
    wrapper: &'static str,
) -> Result<(CanonicalModel, &'static str), String> {
    let inner = text.trim();
    if inner.starts_with('{') {
        CanonicalModel::from_json(inner)
            .map(|model| (model, wrapper))
            .map_err(|e| format!("invalid JSON: {e}"))
    } else {
        CanonicalModel::from_yaml(inner)
            .map(|model| (model, wrapper))
            .map_err(|e| format!("invalid YAML: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: &str = include_str!("../../examples/example-threat-model.yaml");

    #[test]
    fn markdown_fence_imports_canonical_yaml() {
        let md = format!("# Notes\n\n```yaml\n{YAML}```\n");
        let (model, format) = parse_import(&md).unwrap();
        assert_eq!(format, "markdown");
        assert!(model.elements.iter().any(|el| el.id == "api"));
    }

    #[test]
    fn html_pre_imports_canonical_yaml() {
        let html = format!(
            "<html><body><pre>{}</pre></body></html>",
            YAML.replace('<', "&lt;")
        );
        let (model, format) = parse_import(&html).unwrap();
        assert_eq!(format, "html");
        assert!(model.elements.iter().any(|el| el.id == "api"));
    }

    #[test]
    fn pdf_is_rejected() {
        let err = parse_import("%PDF-1.7\n1 0 obj").unwrap_err();
        assert!(err.contains("deferred"), "{err}");
    }

    #[test]
    fn html_without_pre_is_rejected() {
        let err = parse_import("<html><body><p>not a model</p></body></html>").unwrap_err();
        assert!(err.contains("<pre>"), "{err}");
    }
}
