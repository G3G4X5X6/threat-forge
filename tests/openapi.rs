//! OpenAPI coverage check.
//!
//! `AGENTS.md` makes `utoipa` the API contract, so a route that is registered but not documented
//! is a contract defect. This test reads the router registrations straight out of `src/api.rs` and
//! requires the generated document to agree with them in both directions: nothing undocumented,
//! and nothing documented that does not exist.

use std::collections::BTreeSet;
use std::path::PathBuf;

use threat_modeling::api::ApiDoc;
use utoipa::OpenApi;

/// `(METHOD, /api/v1/path)` pairs the router registers.
fn router_routes() -> BTreeSet<(String, String)> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/api.rs");
    let source = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
    let body = &source[source
        .find("pub fn router(")
        .expect("src/api.rs must contain the router function")..];

    let mut routes = BTreeSet::new();
    let mut cursor = 0usize;
    while let Some(found) = body[cursor..].find(".route(") {
        let open = cursor + found + ".route(".len();
        let mut depth = 1usize;
        let mut end = open;
        while depth > 0 && end < body.len() {
            match body.as_bytes()[end] {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            end += 1;
        }
        let block = body[open..end - 1]
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        cursor = end;

        let Some(rest) = block.strip_prefix('"') else {
            continue;
        };
        let Some(close) = rest.find('"') else {
            continue;
        };
        let path = format!("/api/v1{}", &rest[..close]);
        let tail = &rest[close..];
        for (method, _) in METHODS
            .iter()
            .filter_map(|method| Some((method, tail.find(&format!("{method}("))?)))
        {
            routes.insert((method.to_ascii_uppercase(), path.clone()));
        }
    }
    routes
}

const METHODS: &[&str] = &["get", "post", "patch", "put", "delete"];

/// `(METHOD, path)` pairs the generated document publishes.
fn documented_routes() -> BTreeSet<(String, String)> {
    let doc = serde_json::to_value(ApiDoc::openapi()).expect("the OpenAPI document must serialize");
    let paths = doc["paths"]
        .as_object()
        .expect("the document must have a paths object");
    let mut routes = BTreeSet::new();
    for (path, operations) in paths {
        for (method, _) in operations
            .as_object()
            .expect("operations must be an object")
        {
            routes.insert((method.to_ascii_uppercase(), path.clone()));
        }
    }
    routes
}

#[test]
fn every_registered_route_is_published() {
    let registered = router_routes();
    let documented = documented_routes();
    assert!(
        registered.len() > 150,
        "the router extractor found only {} routes; it is probably not parsing",
        registered.len()
    );

    let missing: Vec<&(String, String)> = registered.difference(&documented).collect();
    assert!(
        missing.is_empty(),
        "these routes are registered but absent from the OpenAPI contract (add a \
         #[utoipa::path(...)] attribute and list the handler in ApiDoc):\n{}",
        missing
            .iter()
            .map(|(method, path)| format!("  {method} {path}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn every_published_route_exists() {
    let registered = router_routes();
    let documented = documented_routes();

    let phantom: Vec<&(String, String)> = documented.difference(&registered).collect();
    assert!(
        phantom.is_empty(),
        "the OpenAPI contract publishes routes the router does not serve:\n{}",
        phantom
            .iter()
            .map(|(method, path)| format!("  {method} {path}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}
