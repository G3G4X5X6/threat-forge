//! Rule regression matrix.
//!
//! Every built-in rule must fire on a positive fixture and stay silent on a negative one. The
//! table below is the oracle for that pair, and two further tests keep it honest: the table must
//! cover every built-in rule exactly once, and the rule ids must match a frozen snapshot.
//!
//! Rule ids are persisted in `rule_exceptions` and hashed into candidate fingerprints, so a
//! rename silently orphans stored review decisions. Adding or renaming a rule is therefore a
//! deliberate edit to this file rather than an accident.

use threat_forge::canonical::CanonicalModel;
use threat_forge::db;
use threat_forge::engines::rule::{
    analyze_model, builtin_rules, pack_of, packs_for_profile, RuleDef,
};

/// Rule ids that stored candidates, exceptions and fingerprints already depend on.
const EXPECTED_RULE_IDS: &[&str] = &[
    "api.cross-tenant-access",
    "api.deprecated-version-exposed",
    "api.excessive-data-exposure",
    "api.function-authorization-missing",
    "api.missing-authentication",
    "api.missing-authorization",
    "api.missing-input-validation",
    "api.object-authorization-missing",
    "api.ssrf-user-url-fetch",
    "api.unrestricted-resource-consumption",
    "api.unsafe-third-party-consumption",
    "cloud.component-outside-zone",
    "cloud.exposed-queue",
    "cloud.missing-network-policy",
    "cloud.unencrypted-data-store",
    "cloud.unrestricted-egress",
    "container.host-network",
    "container.mutable-image-tag",
    "container.root-user",
    "container.writable-root-filesystem",
    "core.disclosure-unencrypted-classified-flow",
    "core.trust-boundary-crossing-unencrypted",
    "core.unencrypted-data-flow",
    "identity.credential-in-transit-unprotected",
    "identity.credential-reachability",
    "identity.missing-mfa",
    "identity.privilege-escalation-unverified-authorization",
    "microservice.missing-mtls",
    "stride.disclosure-public-data-store",
    "stride.disclosure-reachable-restricted-data",
    "stride.disclosure-restricted-data",
    "stride.dos-high-availability-unrated",
    "stride.dos-missing-rate-limit",
    "stride.elevation-privileged-workload",
    "stride.repudiation-missing-audit",
    "stride.spoofing-unauthenticated-entry",
    "stride.spoofing-unauthenticated-mesh",
    "stride.tampering-mass-assignment",
    "stride.tampering-unauthenticated-integrity",
    "web.debug-errors-exposed",
    "web.insecure-cookies",
    "web.missing-csrf-protection",
    "web.permissive-cors",
    "web.unauthenticated-admin-interface",
];

struct Case {
    rule: &'static str,
    positive: String,
    negative: String,
}

/// Canonical header every fixture needs.
fn doc(body: &str) -> String {
    format!("schema_version: \"1.0\"\nid: fixture\nname: Fixture\n{body}")
}

/// One element in YAML flow style keeps element-only fixtures on a single line.
fn element(id: &str, ty: &str, props: &str) -> String {
    format!("  - {{id: {id}, type: {ty}, name: {id}, properties: {props}}}\n")
}

/// Elements plus an empty flow list, for rules that never look at flows.
fn elements_only(rows: &[String]) -> String {
    doc(&format!("elements:\n{}flows: []\n", rows.concat()))
}

/// Elements plus explicit flow/extra blocks, for flow-scoped rules.
fn with_flows(rows: &[String], flows: &str, extra: &str) -> String {
    doc(&format!(
        "elements:\n{}flows:\n{flows}{extra}",
        rows.concat()
    ))
}

fn flow(id: &str, source: &str, target: &str, body: &str) -> String {
    format!("  - id: {id}\n    source_id: {source}\n    target_id: {target}\n{body}")
}

fn cases() -> Vec<Case> {
    let a = |id: &str, ty: &str, props: &str| element(id, ty, props);
    vec![
        // --- API endpoint authentication and authorization -------------------------------
        Case {
            rule: "api.missing-authentication",
            positive: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, authentication: {required: false}}")]),
            negative: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, authentication: {required: true}}")]),
        },
        Case {
            rule: "api.missing-authorization",
            positive: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, authentication: {required: true}, authorization: {required: false}}")]),
            // Authorization defaults to required, so leaving it unset must not fire.
            negative: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, authentication: {required: true}}")]),
        },
        // --- Business logic: object-level, function-level and tenant authorization --------
        Case {
            rule: "api.object-authorization-missing",
            positive: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, authentication: {required: true}, authorization: {required: true, object_level: false}}")]),
            // An endpoint that records the ownership check is the control, not the finding.
            negative: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, authentication: {required: true}, authorization: {required: true, object_level: true}}")]),
        },
        Case {
            rule: "api.function-authorization-missing",
            positive: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, authentication: {required: true}, authorization: {required: true, function_level: false}}")]),
            negative: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, authentication: {required: true}, authorization: {required: true, function_level: true}}")]),
        },
        Case {
            rule: "api.cross-tenant-access",
            positive: elements_only(&[a("api", "api_endpoint", "{tenancy: {multi_tenant: true}, authorization: {required: false}}")]),
            // A tenant that records authorization is not the exposure; the flag alone is not one either.
            negative: elements_only(&[a("api", "api_endpoint", "{tenancy: {multi_tenant: true}, authorization: {required: true}}")]),
        },
        // --- Identity: credentials, keys and privileges ------------------------------------
        Case {
            rule: "identity.credential-in-transit-unprotected",
            // The source holds a credential and the flow is not encrypted.
            positive: doc(
                "elements:\n  - {id: svc, type: process, name: svc}\n  - {id: db, type: data_store, name: db}\n\
                 flows:\n  - {id: f1, source_id: svc, target_id: db, encryption: {enabled: false}}\n\
                 assets:\n  - {id: a1, name: DB password, asset_class: credential, element_ids: [svc]}\n",
            ),
            // An encrypted flow, or a source without a credential, is not the finding.
            negative: doc(
                "elements:\n  - {id: svc, type: process, name: svc}\n  - {id: db, type: data_store, name: db}\n\
                 flows:\n  - {id: f1, source_id: svc, target_id: db, encryption: {enabled: true}}\n\
                 assets:\n  - {id: a1, name: DB password, asset_class: credential, element_ids: [svc]}\n",
            ),
        },
        Case {
            rule: "identity.privilege-escalation-unverified-authorization",
            positive: doc(
                "elements:\n  - {id: admin, type: api_endpoint, name: admin, properties: {internet_exposed: true, authorization: {required: true, object_level: false}}}\n\
                 flows: []\n\
                 assets:\n  - {id: a1, name: Admin role, asset_class: privilege, element_ids: [admin]}\n",
            ),
            // Recording the ownership check is the control, not the finding.
            negative: doc(
                "elements:\n  - {id: admin, type: api_endpoint, name: admin, properties: {internet_exposed: true, authorization: {required: true, object_level: true}}}\n\
                 flows: []\n\
                 assets:\n  - {id: a1, name: Admin role, asset_class: privilege, element_ids: [admin]}\n",
            ),
        },
        Case {
            rule: "identity.credential-reachability",
            positive: doc(
                "elements:\n  - {id: edge, type: process, name: edge, properties: {internet_exposed: true}}\n  - {id: vault, type: data_store, name: vault}\n\
                 flows:\n  - {id: f1, source_id: edge, target_id: vault}\n\
                 assets:\n  - {id: a1, name: Signing key, asset_class: key, element_ids: [vault]}\n",
            ),
            // The exposed element holding the credential itself is a different rule's finding.
            negative: doc(
                "elements:\n  - {id: edge, type: process, name: edge, properties: {internet_exposed: true}}\n  - {id: vault, type: data_store, name: vault}\n\
                 flows:\n  - {id: f1, source_id: edge, target_id: vault}\n\
                 assets:\n  - {id: a1, name: Signing key, asset_class: key, element_ids: [edge]}\n",
            ),
        },
        // --- OWASP API Security Top 10 (2023) --------------------------------------------
        Case {
            rule: "api.deprecated-version-exposed",
            positive: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, deprecated: true}")]),
            negative: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true}")]),
        },
        Case {
            rule: "api.excessive-data-exposure",
            positive: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, response_filtering: false}")]),
            negative: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true}")]),
        },
        Case {
            rule: "api.unrestricted-resource-consumption",
            positive: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, request_size_limit: false}")]),
            negative: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true}")]),
        },
        Case {
            rule: "api.ssrf-user-url-fetch",
            positive: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, fetches_user_url: true, url_allowlist: false}")]),
            // Fetching a user URL is only a finding when no allowlist is recorded.
            negative: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, fetches_user_url: true}")]),
        },
        Case {
            rule: "api.unsafe-third-party-consumption",
            positive: elements_only(&[a("api", "api_endpoint", "{third_party_api: true, response_validation: false}")]),
            negative: elements_only(&[a("api", "api_endpoint", "{third_party_api: true}")]),
        },
        // --- Web / API misconfiguration ---------------------------------------------------
        Case {
            rule: "web.debug-errors-exposed",
            positive: elements_only(&[a("web", "application", "{internet_exposed: true, debug_errors: true}")]),
            negative: elements_only(&[a("web", "application", "{internet_exposed: true}")]),
        },
        Case {
            rule: "web.permissive-cors",
            positive: elements_only(&[a("web", "application", "{internet_exposed: true, cors_wildcard: true}")]),
            negative: elements_only(&[a("web", "application", "{internet_exposed: true}")]),
        },
        Case {
            rule: "web.insecure-cookies",
            positive: elements_only(&[a("web", "application", "{internet_exposed: true, secure_cookies: false}")]),
            negative: elements_only(&[a("web", "application", "{internet_exposed: true}")]),
        },
        Case {
            rule: "web.missing-csrf-protection",
            positive: elements_only(&[a("web", "application", "{internet_exposed: true, csrf_protection: false}")]),
            negative: elements_only(&[a("web", "application", "{internet_exposed: true}")]),
        },
        // --- Container hardening ----------------------------------------------------------
        Case {
            rule: "container.host-network",
            positive: elements_only(&[a("svc", "microservice", "{host_network: true}")]),
            negative: elements_only(&[a("svc", "microservice", "{host_network: false}")]),
        },
        Case {
            rule: "container.mutable-image-tag",
            positive: elements_only(&[a("svc", "microservice", "{image_pinned: false}")]),
            negative: elements_only(&[a("svc", "microservice", "{}")]),
        },
        Case {
            rule: "container.root-user",
            positive: elements_only(&[a("svc", "microservice", "{run_as_root: true}")]),
            negative: elements_only(&[a("svc", "microservice", "{run_as_root: false}")]),
        },
        Case {
            rule: "container.writable-root-filesystem",
            positive: elements_only(&[a("svc", "microservice", "{readonly_rootfs: false}")]),
            negative: elements_only(&[a("svc", "microservice", "{}")]),
        },
        Case {
            rule: "stride.elevation-privileged-workload",
            positive: elements_only(&[a("svc", "microservice", "{privileged: true}")]),
            negative: elements_only(&[a("svc", "microservice", "{privileged: false}")]),
        },
        // --- Service identity -------------------------------------------------------------
        Case {
            rule: "microservice.missing-mtls",
            positive: elements_only(&[a("svc", "microservice", "{mtls: false}")]),
            negative: elements_only(&[a("svc", "microservice", "{}")]),
        },
        // --- Cloud placement --------------------------------------------------------------
        Case {
            rule: "cloud.component-outside-zone",
            positive: elements_only(&[a("store", "data_store", "{}")]),
            negative: doc(
                "elements:\n  - {id: store, type: data_store, name: store}\n\
                 flows: []\n\
                 boundaries:\n  - {id: zone, name: Zone, member_ids: [store]}\n",
            ),
        },
        Case {
            rule: "cloud.exposed-queue",
            positive: elements_only(&[a("q", "queue", "{internet_exposed: true, authentication: {required: false}}")]),
            negative: elements_only(&[a("q", "queue", "{internet_exposed: true, authentication: {required: true}}")]),
        },
        Case {
            rule: "cloud.missing-network-policy",
            positive: elements_only(&[a("svc", "microservice", "{network_policy: false}")]),
            negative: elements_only(&[a("svc", "microservice", "{}")]),
        },
        Case {
            rule: "cloud.unencrypted-data-store",
            positive: elements_only(&[a("store", "data_store", "{encryption: {at_rest: false}}")]),
            negative: elements_only(&[a("store", "data_store", "{encryption: {at_rest: true}}")]),
        },
        // --- STRIDE on elements -----------------------------------------------------------
        Case {
            rule: "stride.disclosure-public-data-store",
            positive: elements_only(&[a("store", "data_store", "{public: true}")]),
            negative: elements_only(&[a("store", "data_store", "{public: false}")]),
        },
        Case {
            rule: "stride.disclosure-restricted-data",
            positive: doc(
                "elements:\n  - {id: api, type: process, name: api, properties: {internet_exposed: true}}\n\
                 flows: []\n\
                 data:\n  - {id: d1, name: PAN, classification: restricted, element_ids: [api]}\n",
            ),
            negative: doc(
                "elements:\n  - {id: api, type: process, name: api, properties: {internet_exposed: true}}\n\
                 flows: []\n\
                 data:\n  - {id: d1, name: Log, classification: public, element_ids: [api]}\n",
            ),
        },
        Case {
            rule: "stride.disclosure-reachable-restricted-data",
            // The API itself is clean; a downstream store holds the restricted record.
            positive: doc(
                "elements:\n  - {id: api, type: process, name: api, properties: {internet_exposed: true}}\n  - {id: store, type: data_store, name: store}\n\
                 flows:\n  - {id: f1, source_id: api, target_id: store}\n\
                 data:\n  - {id: d1, name: PAN, classification: restricted, element_ids: [store]}\n",
            ),
            // Move the restricted record onto the API itself: it now handles the data, which this
            // rule deliberately excludes.
            negative: doc(
                "elements:\n  - {id: api, type: process, name: api, properties: {internet_exposed: true}}\n  - {id: store, type: data_store, name: store}\n\
                 flows:\n  - {id: f1, source_id: api, target_id: store}\n\
                 data:\n  - {id: d1, name: PAN, classification: restricted, element_ids: [api]}\n",
            ),
        },
        Case {
            rule: "stride.dos-missing-rate-limit",
            positive: elements_only(&[a("svc", "process", "{internet_exposed: true, rate_limiting: false}")]),
            negative: elements_only(&[a("svc", "process", "{internet_exposed: true, rate_limiting: true}")]),
        },
        Case {
            rule: "stride.repudiation-missing-audit",
            positive: elements_only(&[a("svc", "process", "{internet_exposed: true, audit_logging: false}")]),
            negative: elements_only(&[a("svc", "process", "{internet_exposed: true, audit_logging: true}")]),
        },
        Case {
            rule: "stride.tampering-mass-assignment",
            positive: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, mass_assignment: true}")]),
            negative: elements_only(&[a("api", "api_endpoint", "{internet_exposed: true, mass_assignment: false}")]),
        },
        // --- Flow-scoped rules -------------------------------------------------------------
        Case {
            rule: "core.unencrypted-data-flow",
            positive: with_flows(
                &[a("a", "process", "{}"), a("b", "data_store", "{}")],
                &flow("f1", "a", "b", "    encryption: {enabled: false}\n"),
                "",
            ),
            negative: with_flows(
                &[a("a", "process", "{}"), a("b", "data_store", "{}")],
                &flow("f1", "a", "b", "    encryption: {enabled: true}\n"),
                "",
            ),
        },
        Case {
            rule: "core.disclosure-unencrypted-classified-flow",
            positive: with_flows(
                &[a("a", "process", "{}"), a("b", "data_store", "{}")],
                &flow(
                    "f1",
                    "a",
                    "b",
                    "    encryption: {enabled: false}\n    properties: {classification: restricted}\n",
                ),
                "",
            ),
            negative: with_flows(
                &[a("a", "process", "{}"), a("b", "data_store", "{}")],
                &flow(
                    "f1",
                    "a",
                    "b",
                    "    encryption: {enabled: true}\n    properties: {classification: restricted}\n",
                ),
                "",
            ),
        },
        Case {
            rule: "core.trust-boundary-crossing-unencrypted",
            positive: with_flows(
                &[a("a", "process", "{}"), a("b", "data_store", "{}")],
                &flow(
                    "f1",
                    "a",
                    "b",
                    "    encryption: {enabled: false}\n    properties: {crosses_trust_boundary: true}\n",
                ),
                "",
            ),
            negative: with_flows(
                &[a("a", "process", "{}"), a("b", "data_store", "{}")],
                &flow(
                    "f1",
                    "a",
                    "b",
                    "    encryption: {enabled: true}\n    properties: {crosses_trust_boundary: true}\n",
                ),
                "",
            ),
        },
        Case {
            rule: "stride.spoofing-unauthenticated-entry",
            positive: with_flows(
                &[a("ext", "external_entity", "{}"), a("api", "process", "{}")],
                &flow("f1", "ext", "api", "    authentication: {required: false}\n"),
                "",
            ),
            negative: with_flows(
                &[a("ext", "external_entity", "{}"), a("api", "process", "{}")],
                &flow("f1", "ext", "api", "    authentication: {required: true}\n"),
                "",
            ),
        },
        Case {
            rule: "stride.spoofing-unauthenticated-mesh",
            positive: with_flows(
                &[a("m1", "microservice", "{}"), a("m2", "microservice", "{}")],
                &flow("f1", "m1", "m2", "    authentication: {required: false}\n"),
                "",
            ),
            negative: with_flows(
                &[a("m1", "microservice", "{}"), a("m2", "microservice", "{}")],
                &flow("f1", "m1", "m2", "    authentication: {required: true}\n"),
                "",
            ),
        },
        Case {
            rule: "stride.tampering-unauthenticated-integrity",
            positive: with_flows(
                &[a("a", "process", "{}"), a("b", "data_store", "{}")],
                &flow(
                    "f1",
                    "a",
                    "b",
                    "    authentication: {required: false}\n    properties: {integrity: high}\n",
                ),
                "",
            ),
            negative: with_flows(
                &[a("a", "process", "{}"), a("b", "data_store", "{}")],
                &flow(
                    "f1",
                    "a",
                    "b",
                    "    authentication: {required: true}\n    properties: {integrity: high}\n",
                ),
                "",
            ),
        },
        Case {
            rule: "stride.dos-high-availability-unrated",
            positive: with_flows(
                &[
                    a("ext", "external_entity", "{}"),
                    a("svc", "process", "{internet_exposed: false, rate_limiting: false}"),
                ],
                &flow("f1", "ext", "svc", "    properties: {availability: high}\n"),
                "",
            ),
            negative: with_flows(
                &[
                    a("ext", "external_entity", "{}"),
                    a("svc", "process", "{internet_exposed: false, rate_limiting: true}"),
                ],
                &flow("f1", "ext", "svc", "    properties: {availability: high}\n"),
                "",
            ),
        },
        Case {
            rule: "identity.missing-mfa",
            positive: elements_only(&[a(
                "api",
                "process",
                "{internet_exposed: true, authentication: {required: true}, mfa: false}",
            )]),
            negative: elements_only(&[a(
                "api",
                "process",
                "{internet_exposed: true, authentication: {required: true}, mfa: true}",
            )]),
        },
        Case {
            rule: "web.unauthenticated-admin-interface",
            positive: elements_only(&[a(
                "admin",
                "process",
                "{internet_exposed: true, admin_interface: true, authentication: {required: false}}",
            )]),
            negative: elements_only(&[a(
                "admin",
                "process",
                "{internet_exposed: true, admin_interface: true, authentication: {required: true}}",
            )]),
        },
        Case {
            rule: "api.missing-input-validation",
            positive: elements_only(&[a(
                "api",
                "api_endpoint",
                "{internet_exposed: true, input_validation: false}",
            )]),
            negative: elements_only(&[a(
                "api",
                "api_endpoint",
                "{internet_exposed: true, input_validation: true}",
            )]),
        },
        Case {
            rule: "cloud.unrestricted-egress",
            positive: elements_only(&[a(
                "worker",
                "process",
                "{unrestricted_egress: true}",
            )]),
            negative: elements_only(&[a(
                "worker",
                "process",
                "{unrestricted_egress: false}",
            )]),
        },

    ]
}

fn hits_for(rule: &RuleDef, yaml: &str) -> usize {
    let model = CanonicalModel::from_yaml(yaml).unwrap_or_else(|err| {
        panic!(
            "fixture for {} is not valid canonical YAML: {err}\n{yaml}",
            rule.id
        )
    });
    analyze_model(&model, std::slice::from_ref(rule))
        .unwrap_or_else(|err| panic!("analyze failed for {}: {err}", rule.id))
        .len()
}

#[test]
fn every_builtin_rule_has_exactly_one_fixture_pair() {
    let table = cases();
    let rules = builtin_rules();
    let mut problems = Vec::new();

    for rule in &rules {
        match table.iter().filter(|case| case.rule == rule.id).count() {
            0 => problems.push(format!("no positive/negative fixture for {}", rule.id)),
            1 => {}
            n => problems.push(format!("{n} fixture pairs for {}", rule.id)),
        }
    }
    for case in &table {
        if !rules.iter().any(|rule| rule.id == case.rule) {
            problems.push(format!("fixture refers to unknown rule {}", case.rule));
        }
    }

    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn positive_fixtures_fire_and_negative_fixtures_stay_silent() {
    let table = cases();
    let mut failures = Vec::new();

    for rule in builtin_rules() {
        let case = table
            .iter()
            .find(|case| case.rule == rule.id)
            .unwrap_or_else(|| panic!("no fixture pair for {}", rule.id));

        if hits_for(&rule, &case.positive) == 0 {
            failures.push(format!("{} did not fire on its positive fixture", rule.id));
        }
        let negative = hits_for(&rule, &case.negative);
        if negative != 0 {
            failures.push(format!(
                "{} fired {negative} time(s) on its negative fixture",
                rule.id
            ));
        }
    }

    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn rule_ids_match_the_frozen_snapshot() {
    // Stored rule exceptions and candidate fingerprints key off these ids, so a rename would
    // silently orphan review decisions. Change this list only alongside a migration.
    let mut ids: Vec<String> = builtin_rules().iter().map(|rule| rule.id.clone()).collect();
    ids.sort();
    let expected: Vec<String> = EXPECTED_RULE_IDS.iter().map(|id| id.to_string()).collect();
    assert_eq!(ids, expected);
}

#[test]
fn every_rule_pack_is_reachable_from_a_kit_profile() {
    // A rule in a pack no kit loads would never run, so it must not ship.
    const PROFILES: &[&str] = &["sdl", "web-api", "cloud", "microservice"];
    let mut reachable: Vec<&str> = Vec::new();
    for profile in PROFILES {
        for pack in packs_for_profile(Some(profile)).unwrap_or(&[]) {
            if !reachable.contains(pack) {
                reachable.push(pack);
            }
        }
    }

    let mut problems = Vec::new();
    for rule in builtin_rules() {
        let pack = pack_of(&rule);
        if !reachable.contains(&pack) {
            problems.push(format!(
                "{} lives in pack {pack}, which no kit profile loads",
                rule.id
            ));
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

#[tokio::test]
async fn every_rule_references_a_seeded_library_and_control() {
    // A dangling library or control id would leave a candidate with no threat-library taxonomy
    // and a recommendation naming a control the catalog does not have.
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_path(&dir.path().join("rules.db")).await.unwrap();

    let libraries: Vec<String> = threat_forge::sql_scalar!(
        "SELECT library_id FROM threat_library_items WHERE organization_id IS NULL",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let controls: Vec<String> =
        threat_forge::sql_scalar!("SELECT control_id FROM controls WHERE organization_id IS NULL")
            .fetch_all(&pool)
            .await
            .unwrap();

    let mut problems = Vec::new();
    for rule in builtin_rules() {
        if let Some(library_id) = rule.threat.library_id.as_deref() {
            if !libraries.iter().any(|id| id == library_id) {
                problems.push(format!(
                    "{} references unseeded threat library {library_id}",
                    rule.id
                ));
            }
        }
        for recommendation in &rule.recommendations {
            if let Some(control_id) = recommendation.control_id() {
                if !controls.iter().any(|id| id == control_id) {
                    problems.push(format!(
                        "{} recommends unseeded control {control_id}",
                        rule.id
                    ));
                }
            }
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// A library item whose taxonomy references a key the catalog does not have cannot be
/// instantiated at all: `POST /threat-models/{id}/threats` validates the copied mappings and
/// answers 400. Seeding and the builtin corpus therefore have to move together.
#[tokio::test]
async fn every_library_taxonomy_mapping_resolves_in_the_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_path(&dir.path().join("taxonomy.db"))
        .await
        .unwrap();

    let libraries: Vec<(String, String)> = sqlx::query_as(
        "SELECT library_id, taxonomy_json FROM threat_library_items WHERE organization_id IS NULL",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let known: Vec<(String, String)> =
        sqlx::query_as("SELECT scheme, key FROM taxonomy_items WHERE organization_id IS NULL")
            .fetch_all(&pool)
            .await
            .unwrap();

    let mut problems = Vec::new();
    for (library_id, raw) in libraries {
        for mapping in serde_json::from_str::<Vec<serde_json::Value>>(&raw).unwrap_or_default() {
            let scheme = mapping["scheme"].as_str().unwrap_or("");
            let key = mapping["key"].as_str().unwrap_or("");
            if !known
                .iter()
                .any(|(item_scheme, item_key)| item_scheme == scheme && item_key == key)
            {
                problems.push(format!("{library_id} -> {scheme}/{key}"));
            }
        }
    }

    assert!(
        problems.is_empty(),
        "library taxonomy with no catalog entry: {problems:#?}"
    );
}

#[test]
fn every_rule_declares_a_known_pack_severity_and_evidence() {
    const PACKS: &[&str] = &[
        "core",
        "stride",
        "web",
        "api",
        "cloud",
        "container",
        "microservice",
        "identity",
    ];
    const SEVERITIES: &[&str] = &["low", "medium", "high", "critical"];

    for rule in builtin_rules() {
        let pack = pack_of(&rule);
        assert!(
            PACKS.contains(&pack),
            "{} resolves to unknown pack {pack}",
            rule.id
        );
        assert!(
            SEVERITIES.contains(&rule.threat.severity.as_str()),
            "{} declares severity {}",
            rule.id,
            rule.threat.severity
        );
        assert!(
            rule.evidence
                .template
                .as_deref()
                .is_some_and(|template| !template.trim().is_empty()),
            "{} must state evidence for its conclusion",
            rule.id
        );
        assert!(
            !rule.conditions.all.is_empty() || !rule.conditions.any.is_empty(),
            "{} declares no conditions",
            rule.id
        );
        assert!(
            !rule.recommendations.is_empty(),
            "{} recommends no control or action",
            rule.id
        );
    }
}
