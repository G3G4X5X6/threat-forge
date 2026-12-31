use crate::db::DbPool;

use crate::domain::Permission;
use crate::engines::risk::{RiskMethod, RiskModelDef};
use crate::engines::rule::builtin_rules;
use crate::error::AppResult;
use crate::ids::{new_id, now};

/// Evidence a built-in control asks for. The stored technical report reads it from the
/// seeded control catalog; a report rendered from a model file has no database, so it reads
/// the same text here.
pub fn builtin_evidence_requirement(control_id: &str) -> &'static str {
    match control_id {
        "authentication-required" => {
            "Record the login challenge (IdP config, screenshot, or policy) that proves the interface rejects unauthenticated callers."
        }
        "encrypt-in-transit" => {
            "Record TLS (or equivalent) configuration or a packet capture showing encryption on the crossing flow."
        }
        "authenticate-high-integrity" => {
            "Record the channel authentication or message signature that protects the high-integrity flow."
        }
        "csrf-protection" => {
            "Record anti-CSRF token configuration or a browser test that a state-changing request without the token is rejected."
        }
        "private-data-store" => {
            "Record network policy or cloud config showing the store is not on a public address."
        }
        "non-privileged-workload" => {
            "Record the workload security context or process user showing extra host authority is not granted."
        }
        "allowlist-mass-assignment" => {
            "Record the request-binding allowlist or failing test for unexpected fields."
        }
        "audit-logging" => {
            "Record a log sample with actor, action, and object for a security-relevant event."
        }
        "rate-limiting" => {
            "Record the rate-limit policy or a test that excess requests are throttled."
        }
        "encrypt-at-rest" => {
            "Record encryption-at-rest configuration for the store."
        }
        "place-in-trust-zone" => {
            "Record the VPC, cluster, or equivalent membership for the component."
        }
        "restrict-host-network" => {
            "Record the pod or process network namespace showing hostNetwork is off, or a signed exception."
        }
        "authorization-required" => {
            "Record object/function authorization policy or a test that an authenticated caller without permission is denied."
        }
        "secure-cookies" => {
            "Record Set-Cookie headers or session config showing the Secure flag."
        }
        "require-mtls" => {
            "Record mesh or service TLS policy showing mutual authentication is required."
        }
        "isolate-restricted-data" => {
            "Record the flow or network policy showing restricted data is not reachable from the internet-exposed component."
        }
        "response-filtering" => {
            "Record the response serializer or schema showing only entitled fields are returned for a sample object."
        }
        "request-size-limit" => {
            "Record the body-size limit configuration or a test that an oversized request is rejected."
        }
        "require-mfa" => {
            "Record MFA enrollment and a test that password-only sign-in is refused."
        }
        "protect-admin-interface" => {
            "Record authentication on the admin surface and a test that anonymous admin calls fail."
        }
        "validate-input" => {
            "Record schema validation and a test that malformed input is rejected."
        }
        "restrict-egress" => {
            "Record the egress allowlist or network policy and a test that undeclared destinations are blocked."
        }
        "url-allowlist" => {
            "Record the allowlist and a test that a caller-supplied URL outside it is refused."
        }
        "validate-third-party-response" => {
            "Record the schema or signature validation applied to the third-party response."
        }
        "suppress-debug-errors" => {
            "Record a production error response showing no stack trace or internal detail."
        }
        "restrict-cors-origin" => {
            "Record the CORS configuration showing explicit allowed origins rather than a wildcard."
        }
        "non-root-user" => {
            "Record the container security context or process user showing a non-root UID."
        }
        "readonly-root-filesystem" => {
            "Record the mount configuration showing the root filesystem is read-only."
        }
        "retire-deprecated-version" => {
            "Record the gateway or routing rule showing the retired version is no longer reachable."
        }
        "network-policy" => {
            "Record the network policy, security group, or mesh authorization showing allowed peers."
        }
        "pin-image-digest" => {
            "Record the workload spec showing the image referenced by digest."
        }
        "object-level-authorization" => {
            "Record the authorization check that resolves the object from the authenticated subject, or a test where A's token is used against B's object id and the answer is 403."
        }
        "function-level-authorization" => {
            "Record the role or entitlement check on the privileged function, or a test where a lower-privileged caller is denied."
        }
        "tenant-isolation" => {
            "Record the tenant predicate applied to every query, or a test showing one tenant's identifier cannot read another tenant's record."
        }
        _ => "Record configuration or test evidence that the control is in place.",
    }
}

/// `(control_id, evidence requirement)` for every built-in control, the catalog rows the
/// stored technical report cites as `required:` on each control line.
pub fn builtin_control_evidence_catalog() -> Vec<(String, String)> {
    const IDS: &[&str] = &[
        "authentication-required",
        "encrypt-in-transit",
        "authenticate-high-integrity",
        "csrf-protection",
        "private-data-store",
        "non-privileged-workload",
        "allowlist-mass-assignment",
        "audit-logging",
        "rate-limiting",
        "encrypt-at-rest",
        "place-in-trust-zone",
        "restrict-host-network",
        "authorization-required",
        "object-level-authorization",
        "function-level-authorization",
        "tenant-isolation",
        "secure-cookies",
        "require-mtls",
        "isolate-restricted-data",
        "response-filtering",
        "request-size-limit",
        "url-allowlist",
        "require-mfa",
        "protect-admin-interface",
        "validate-input",
        "restrict-egress",
        "validate-third-party-response",
        "suppress-debug-errors",
        "restrict-cors-origin",
        "non-root-user",
        "readonly-root-filesystem",
        "retire-deprecated-version",
        "network-policy",
        "pin-image-digest",
    ];
    IDS.iter()
        .map(|id| {
            (
                (*id).to_string(),
                builtin_evidence_requirement(id).to_string(),
            )
        })
        .collect()
}

pub async fn seed(pool: &DbPool) -> AppResult<()> {
    let ts = now();
    for (key, description) in Permission::all_keys() {
        crate::sql!("INSERT INTO permissions (id, key, description) VALUES (?, ?, ?) ON CONFLICT DO NOTHING")
            .bind(key)
            .bind(key)
            .bind(description)
            .execute(pool)
            .await?;
    }

    let roles = [
        ("role-owner", "owner", "Organization owner"),
        ("role-admin", "admin", "Organization administrator"),
        (
            "role-security-engineer",
            "security_engineer",
            "Security engineer",
        ),
        ("role-member", "member", "Project member"),
        ("role-viewer", "viewer", "Read-only viewer"),
    ];
    for (id, name, description) in roles {
        crate::sql!(
            "INSERT INTO roles (id, organization_id, name, description, is_system, created_at) VALUES (?, NULL, ?, ?, TRUE, ?) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(name)
        .bind(description)
        .bind(&ts)
        .execute(pool)
        .await?;
    }

    let owner_all = Permission::all_keys();
    let engineer = [
        "project.read",
        "project.write",
        "model.read",
        "model.write",
        "model.lock",
        "model.approve",
        "threat.review",
        "risk.override",
        "control.verify",
        "requirement.verify",
        "rule.publish",
        "report.generate",
        "analysis.run",
        "audit.read",
    ];
    let member = [
        "project.read",
        "model.read",
        "model.write",
        "analysis.run",
        "report.generate",
        "threat.review",
        "control.verify",
        "requirement.verify",
    ];
    let viewer = ["project.read", "model.read", "audit.read"];

    grant(pool, "role-owner", owner_all.iter().map(|(k, _)| *k)).await?;
    grant(pool, "role-admin", owner_all.iter().map(|(k, _)| *k)).await?;
    grant(pool, "role-security-engineer", engineer.into_iter()).await?;
    grant(pool, "role-member", member.into_iter()).await?;
    grant(pool, "role-viewer", viewer.into_iter()).await?;

    // Three global risk models, one per scoring method. DREAD is the platform default; an
    // organization points itself at another by storing its own model and setting it as the org
    // default, which is what overrides these rows.
    for (id, name, method, is_default) in [
        ("risk-dread", "Default DREAD", RiskMethod::Dread, true),
        ("risk-cvss31", "CVSS v3.1 base", RiskMethod::Cvss31, false),
        (
            "risk-matrix",
            "Likelihood x Impact 5x5",
            RiskMethod::Matrix,
            false,
        ),
    ] {
        let definition = serde_json::to_string(&RiskModelDef::for_method(method))?;
        crate::sql!(
            "INSERT INTO risk_models (id, organization_id, name, version, definition_json, is_default, created_at)
             VALUES (?, NULL, ?, '1.0.0', ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(name)
        .bind(&definition)
        .bind(is_default)
        .bind(&ts)
        .execute(pool)
        .await?;
    }

    crate::sql!(
        "INSERT INTO rule_packs (id, organization_id, pack_id, name, version, status, immutable, created_at)
         VALUES ('pack-core', NULL, 'core', 'Core + STRIDE + API', '1.0.0', 'published', TRUE, ?) ON CONFLICT DO NOTHING",
    )
    .bind(&ts)
    .execute(pool)
    .await?;
    for (id, pack_id, name) in [
        ("pack-web", "web", "Web application"),
        ("pack-api", "api", "API"),
        ("pack-cloud", "cloud", "Cloud native"),
        ("pack-container", "container", "Container / Kubernetes"),
        ("pack-identity", "identity", "Identity and credentials"),
    ] {
        crate::sql!(
            "INSERT INTO rule_packs (id, organization_id, pack_id, name, version, status, immutable, created_at)
             VALUES (?, NULL, ?, ?, '1.0.0', 'published', TRUE, ?) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(pack_id)
        .bind(name)
        .bind(&ts)
        .execute(pool)
        .await?;
    }

    for rule in builtin_rules() {
        let yaml = serde_yaml::to_string(&rule).unwrap_or_default();
        let pack = rule.id.split('.').next().unwrap_or("core");
        let pack = match pack {
            "web" | "api" | "cloud" | "container" | "stride" | "core" => pack,
            _ => "core",
        };
        crate::sql!(
            "INSERT INTO rule_versions (id, organization_id, pack_id, rule_id, version, name, status, yaml_text, created_at)
             VALUES (?, NULL, ?, ?, ?, ?, 'published', ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(new_id())
        .bind(pack)
        .bind(&rule.id)
        .bind(&rule.version)
        .bind(rule.name.as_deref().unwrap_or(&rule.id))
        .bind(&yaml)
        .bind(&ts)
        .execute(pool)
        .await?;
    }

    let taxonomy = [
        (
            "STRIDE",
            "spoofing",
            "Spoofing",
            Some("Pretending to be something or someone else"),
        ),
        (
            "STRIDE",
            "tampering",
            "Tampering",
            Some("Modifying data or code"),
        ),
        (
            "STRIDE",
            "repudiation",
            "Repudiation",
            Some("Claiming to not have performed an action"),
        ),
        (
            "STRIDE",
            "information-disclosure",
            "Information Disclosure",
            Some("Exposing information to unauthorized actors"),
        ),
        (
            "STRIDE",
            "denial-of-service",
            "Denial of Service",
            Some("Denying or degrading service"),
        ),
        (
            "STRIDE",
            "elevation-of-privilege",
            "Elevation of Privilege",
            Some("Gaining capabilities without proper authorization"),
        ),
        ("CWE", "CWE-287", "Improper Authentication", None),
        ("CWE", "CWE-20", "Improper Input Validation", None),
        (
            "CWE",
            "CWE-308",
            "Use of Single-factor Authentication",
            None,
        ),
        (
            "CWE",
            "CWE-441",
            "Unintended Proxy or Intermediary ('Confused Deputy')",
            None,
        ),
        (
            "CWE",
            "CWE-306",
            "Missing Authentication for Critical Function",
            None,
        ),
        (
            "CWE",
            "CWE-319",
            "Cleartext Transmission of Sensitive Information",
            None,
        ),
        (
            "CWE",
            "CWE-311",
            "Missing Encryption of Sensitive Data",
            None,
        ),
        (
            "CWE",
            "CWE-668",
            "Exposure of Resource to Wrong Sphere",
            None,
        ),
        ("CWE", "CWE-352", "Cross-Site Request Forgery (CSRF)", None),
        (
            "CWE",
            "CWE-250",
            "Execution with Unnecessary Privileges",
            None,
        ),
        (
            "CWE",
            "CWE-915",
            "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
            None,
        ),
        ("CWE", "CWE-778", "Insufficient Logging", None),
        (
            "CWE",
            "CWE-770",
            "Allocation of Resources Without Limits or Throttling",
            None,
        ),
        // Every key a builtin threat library copies onto a threat must exist here, otherwise
        // instantiating that library item fails taxonomy validation outright.
        (
            "CWE",
            "CWE-209",
            "Generation of Error Message Containing Sensitive Information",
            None,
        ),
        (
            "CWE",
            "CWE-213",
            "Exposure of Sensitive Information Due to Incompatible Policies",
            None,
        ),
        (
            "CWE",
            "CWE-345",
            "Insufficient Verification of Data Authenticity",
            None,
        ),
        (
            "CWE",
            "CWE-494",
            "Download of Code Without Integrity Check",
            None,
        ),
        (
            "CWE",
            "CWE-614",
            "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
            None,
        ),
        (
            "CWE",
            "CWE-732",
            "Incorrect Permission Assignment for Critical Resource",
            None,
        ),
        ("CWE", "CWE-862", "Missing Authorization", None),
        ("CWE", "CWE-285", "Improper Authorization", None),
        (
            "CWE",
            "CWE-639",
            "Authorization Bypass Through User-Controlled Key",
            None,
        ),
        (
            "CWE",
            "CWE-566",
            "Authorization Bypass Through User-Controlled SQL Primary Key",
            None,
        ),
        (
            "CWE",
            "CWE-319",
            "Cleartext Transmission of Sensitive Information",
            None,
        ),
        (
            "CWE",
            "CWE-522",
            "Insufficiently Protected Credentials",
            None,
        ),
        ("CWE", "CWE-918", "Server-Side Request Forgery (SSRF)", None),
        (
            "CWE",
            "CWE-923",
            "Improper Restriction of Communication Channel to Intended Endpoints",
            None,
        ),
        (
            "CWE",
            "CWE-942",
            "Permissive Cross-domain Policy with Untrusted Domains",
            None,
        ),
        (
            "CWE",
            "CWE-1059",
            "Insufficient Technical Documentation",
            None,
        ),
        ("OWASP", "A01:2021", "Broken Access Control", None),
        ("OWASP", "A02:2021", "Cryptographic Failures", None),
        ("OWASP", "A03:2021", "Injection", None),
        ("OWASP", "A04:2021", "Insecure Design", None),
        ("OWASP", "A05:2021", "Security Misconfiguration", None),
        (
            "OWASP",
            "A07:2021",
            "Identification and Authentication Failures",
            None,
        ),
        // OWASP API Security Top 10 (2023), the items the builtin api/web packs map onto threats.
        (
            "OWASP",
            "API1:2023",
            "Broken Object Level Authorization",
            Some("OWASP API Security Top 10 (2023)"),
        ),
        (
            "OWASP",
            "API2:2023",
            "Broken Authentication",
            Some("OWASP API Security Top 10 (2023)"),
        ),
        (
            "OWASP",
            "API3:2023",
            "Broken Object Property Level Authorization",
            Some("OWASP API Security Top 10 (2023)"),
        ),
        (
            "OWASP",
            "API4:2023",
            "Unrestricted Resource Consumption",
            Some("OWASP API Security Top 10 (2023)"),
        ),
        (
            "OWASP",
            "API5:2023",
            "Broken Function Level Authorization",
            Some("OWASP API Security Top 10 (2023)"),
        ),
        (
            "OWASP",
            "API6:2023",
            "Unrestricted Access to Sensitive Business Flows",
            Some("OWASP API Security Top 10 (2023)"),
        ),
        (
            "OWASP",
            "API7:2023",
            "Server Side Request Forgery",
            Some("OWASP API Security Top 10 (2023)"),
        ),
        (
            "OWASP",
            "API8:2023",
            "Security Misconfiguration",
            Some("OWASP API Security Top 10 (2023)"),
        ),
        (
            "OWASP",
            "API9:2023",
            "Improper Inventory Management",
            Some("OWASP API Security Top 10 (2023)"),
        ),
        (
            "OWASP",
            "API10:2023",
            "Unsafe Consumption of APIs",
            Some("OWASP API Security Top 10 (2023)"),
        ),
        ("CAPEC", "CAPEC-151", "Identity Spoofing", None),
        ("CAPEC", "CAPEC-62", "Cross Site Request Forgery", None),
        ("CAPEC", "CAPEC-233", "Privilege Escalation", None),
        (
            "NIST",
            "AC-2",
            "Account Management",
            Some("NIST SP 800-53 Rev. 5"),
        ),
        (
            "NIST",
            "AC-3",
            "Access Enforcement",
            Some("NIST SP 800-53 Rev. 5"),
        ),
        (
            "NIST",
            "SC-8",
            "Transmission Confidentiality and Integrity",
            Some("NIST SP 800-53 Rev. 5"),
        ),
        (
            "NIST",
            "AU-2",
            "Event Logging",
            Some("NIST SP 800-53 Rev. 5"),
        ),
        (
            "ISO",
            "A.5.15",
            "Access control",
            Some("ISO/IEC 27001:2022 Annex A"),
        ),
        (
            "ISO",
            "A.8.24",
            "Use of cryptography",
            Some("ISO/IEC 27001:2022 Annex A"),
        ),
        (
            "ISO",
            "A.8.15",
            "Logging",
            Some("ISO/IEC 27001:2022 Annex A"),
        ),
        (
            "ISO",
            "A.8.9",
            "Configuration management",
            Some("ISO/IEC 27001:2022 Annex A"),
        ),
    ];
    for (scheme, key, name, description) in taxonomy {
        let id = format!(
            "tax-{}-{}",
            scheme.to_ascii_lowercase(),
            key.to_ascii_lowercase().replace([':', '/'], "-")
        );
        crate::sql!(
            "INSERT INTO taxonomy_items (id, organization_id, scheme, key, name, description)
             VALUES (?, NULL, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(&id)
        .bind(scheme)
        .bind(key)
        .bind(name)
        .bind(description)
        .execute(pool)
        .await?;
    }

    let library = [
        (
            "missing-authentication",
            "Missing Authentication",
            "Missing Authentication",
            "high",
            "spoofing",
            r#"[{"scheme":"STRIDE","key":"spoofing"},{"scheme":"CWE","key":"CWE-306"},{"scheme":"OWASP","key":"A07:2021"},{"scheme":"ATT&CK","key":"T1190"}]"#,
        ),
        (
            "missing-encryption",
            "Missing Encryption in Transit",
            "Missing Encryption in Transit",
            "medium",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-319"},{"scheme":"OWASP","key":"A02:2021"},{"scheme":"ATT&CK","key":"T1040"}]"#,
        ),
        (
            "spoofing-entry",
            "Spoofing at System Entry",
            "Spoofing at System Entry",
            "high",
            "spoofing",
            r#"[{"scheme":"STRIDE","key":"spoofing"},{"scheme":"CWE","key":"CWE-287"},{"scheme":"CAPEC","key":"CAPEC-151"}]"#,
        ),
        (
            "boundary-crossing-unencrypted",
            "Unencrypted Trust Boundary Crossing",
            "Unencrypted Trust Boundary Crossing",
            "high",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-319"},{"scheme":"OWASP","key":"A02:2021"},{"scheme":"ATT&CK","key":"T1040"}]"#,
        ),
        (
            "missing-csrf-protection",
            "Missing CSRF Protection",
            "Missing CSRF Protection",
            "medium",
            "tampering",
            r#"[{"scheme":"STRIDE","key":"tampering"},{"scheme":"CWE","key":"CWE-352"},{"scheme":"CAPEC","key":"CAPEC-62"}]"#,
        ),
        (
            "public-data-store",
            "Public Data Store",
            "Public Data Store",
            "high",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"OWASP","key":"A01:2021"},{"scheme":"ATT&CK","key":"T1213"}]"#,
        ),
        (
            "restricted-data-exposure",
            "Restricted Data Exposure",
            "An internet-exposed component is linked to restricted data in the inventory.",
            "high",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"}]"#,
        ),
        (
            "reachable-restricted-data",
            "Reachable Restricted Data",
            "An internet-exposed component can reach restricted data within three flow hops.",
            "high",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"}]"#,
        ),
        (
            "privileged-workload",
            "Privileged Workload",
            "Process or workload running with extra authority.",
            "high",
            "elevation-of-privilege",
            r#"[{"scheme":"STRIDE","key":"elevation-of-privilege"},{"scheme":"CWE","key":"CWE-250"},{"scheme":"CAPEC","key":"CAPEC-233"},{"scheme":"ATT&CK","key":"T1548"}]"#,
        ),
        (
            "mass-assignment",
            "Mass Assignment",
            "Mass Assignment",
            "medium",
            "tampering",
            r#"[{"scheme":"STRIDE","key":"tampering"},{"scheme":"CWE","key":"CWE-915"},{"scheme":"OWASP","key":"A04:2021"},{"scheme":"ATT&CK","key":"T1190"}]"#,
        ),
        (
            "unauthenticated-high-integrity",
            "Unauthenticated High-Integrity Flow",
            "A flow marked high integrity does not require authentication.",
            "high",
            "tampering",
            r#"[{"scheme":"STRIDE","key":"tampering"},{"scheme":"CWE","key":"CWE-345"}]"#,
        ),
        (
            "missing-audit",
            "Missing Audit Logging",
            "Missing Audit Logging",
            "medium",
            "repudiation",
            r#"[{"scheme":"STRIDE","key":"repudiation"},{"scheme":"CWE","key":"CWE-778"},{"scheme":"ATT&CK","key":"T1562"}]"#,
        ),
        (
            "missing-rate-limit",
            "Missing Rate Limiting",
            "Missing Rate Limiting",
            "medium",
            "denial-of-service",
            r#"[{"scheme":"STRIDE","key":"denial-of-service"},{"scheme":"CWE","key":"CWE-770"},{"scheme":"ATT&CK","key":"T1499"}]"#,
        ),
        (
            "missing-encryption-at-rest",
            "Missing Encryption at Rest",
            "Data store does not record encryption at rest.",
            "high",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-311"},{"scheme":"OWASP","key":"A02:2021"}]"#,
        ),
        (
            "exposed-unauthenticated-queue",
            "Exposed Unauthenticated Queue",
            "Message queue is reachable from the internet without authentication.",
            "high",
            "spoofing",
            r#"[{"scheme":"STRIDE","key":"spoofing"},{"scheme":"CWE","key":"CWE-306"},{"scheme":"OWASP","key":"A07:2021"}]"#,
        ),
        (
            "component-outside-trust-zone",
            "Component Outside Trust Zone",
            "Workload, store, or queue is not inside a VPC, cluster, or other trust zone.",
            "medium",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-668"}]"#,
        ),
        (
            "host-network-workload",
            "Host Network Workload",
            "Process or workload shares the host network namespace.",
            "high",
            "elevation-of-privilege",
            r#"[{"scheme":"STRIDE","key":"elevation-of-privilege"},{"scheme":"CWE","key":"CWE-668"}]"#,
        ),
        (
            "missing-authorization",
            "Missing Authorization",
            "Authenticated interface does not record object or function-level authorization.",
            "high",
            "elevation-of-privilege",
            r#"[{"scheme":"STRIDE","key":"elevation-of-privilege"},{"scheme":"CWE","key":"CWE-862"},{"scheme":"OWASP","key":"A01:2021"}]"#,
        ),
        (
            "object-authorization-missing",
            "Missing Object-Level Authorization",
            "Endpoint authenticates the caller but does not record an ownership check on the object it acts on.",
            "high",
            "elevation-of-privilege",
            r#"[{"scheme":"STRIDE","key":"elevation-of-privilege"},{"scheme":"CWE","key":"CWE-639"},{"scheme":"OWASP","key":"API1:2023"}]"#,
        ),
        (
            "function-authorization-missing",
            "Missing Function-Level Authorization",
            "Privileged function is reachable by an authenticated caller without a recorded role or entitlement check.",
            "high",
            "elevation-of-privilege",
            r#"[{"scheme":"STRIDE","key":"elevation-of-privilege"},{"scheme":"CWE","key":"CWE-285"},{"scheme":"OWASP","key":"API5:2023"}]"#,
        ),
        (
            "cross-tenant-access",
            "Cross-Tenant Access",
            "Multi-tenant component does not record a tenant predicate, so one tenant's identifier may read another's record.",
            "critical",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-566"},{"scheme":"OWASP","key":"API1:2023"}]"#,
        ),

        (
            "missing-mfa",
            "Missing Multi-Factor Authentication",
            "Internet-facing authentication does not record a second factor, so a stolen password may be enough.",
            "high",
            "spoofing",
            r#"[{"scheme":"STRIDE","key":"spoofing"},{"scheme":"CWE","key":"CWE-308"},{"scheme":"OWASP","key":"A07:2021"}]"#,
        ),
        (
            "unauthenticated-admin-interface",
            "Unauthenticated Admin Interface",
            "An administrative interface is reachable from the internet without recorded authentication.",
            "critical",
            "elevation-of-privilege",
            r#"[{"scheme":"STRIDE","key":"elevation-of-privilege"},{"scheme":"CWE","key":"CWE-306"},{"scheme":"OWASP","key":"A01:2021"}]"#,
        ),
        (
            "missing-input-validation",
            "Missing Input Validation",
            "An internet-exposed interface does not record validation of caller-supplied input.",
            "high",
            "tampering",
            r#"[{"scheme":"STRIDE","key":"tampering"},{"scheme":"CWE","key":"CWE-20"},{"scheme":"OWASP","key":"A03:2021"}]"#,
        ),
        (
            "unrestricted-egress",
            "Unrestricted Egress",
            "A workload may reach arbitrary external destinations without a deny-by-default egress policy.",
            "medium",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-441"}]"#,
        ),

        (
            "credential-in-transit-exposed",
            "Credential Exposed in Transit",
            "A component holding a credential or key sends over a flow that is not encrypted.",
            "high",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-319"}]"#,
        ),
        (
            "privilege-authorization-unverified",
            "Privileged Asset Without Ownership Check",
            "Internet-facing component holds a privilege asset but records no ownership check before acting on it.",
            "high",
            "elevation-of-privilege",
            r#"[{"scheme":"STRIDE","key":"elevation-of-privilege"},{"scheme":"CWE","key":"CWE-639"},{"scheme":"OWASP","key":"API1:2023"}]"#,
        ),
        (
            "credential-reachability",
            "Credential Reachable From the Internet",
            "Internet-exposed component can reach a component that holds a credential or key.",
            "high",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-522"}]"#,
        ),
        (
            "insecure-cookies",
            "Insecure Cookies",
            "Internet-facing application does not record Secure cookie flags.",
            "medium",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-614"},{"scheme":"OWASP","key":"A05:2021"}]"#,
        ),
        (
            "missing-mtls",
            "Missing Mutual TLS",
            "Service or workload does not record mutual TLS for east-west identity.",
            "high",
            "spoofing",
            r#"[{"scheme":"STRIDE","key":"spoofing"},{"scheme":"CWE","key":"CWE-287"}]"#,
        ),
        (
            "excessive-data-exposure",
            "Excessive Data Exposure",
            "Internet-exposed interface returns more object data than the caller needs.",
            "high",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-213"},{"scheme":"OWASP","key":"API3:2023"}]"#,
        ),
        (
            "unrestricted-resource-consumption",
            "Unrestricted Resource Consumption",
            "Internet-exposed interface does not bound the size of an accepted request.",
            "medium",
            "denial-of-service",
            r#"[{"scheme":"STRIDE","key":"denial-of-service"},{"scheme":"CWE","key":"CWE-770"},{"scheme":"OWASP","key":"API4:2023"}]"#,
        ),
        (
            "ssrf-user-supplied-url",
            "Server-Side Request Forgery",
            "Interface fetches a caller-supplied URL without a destination allowlist.",
            "high",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-918"},{"scheme":"OWASP","key":"API7:2023"}]"#,
        ),
        (
            "unsafe-third-party-api-consumption",
            "Unsafe Third-Party API Consumption",
            "Third-party API response is consumed without validating its shape or content.",
            "medium",
            "tampering",
            r#"[{"scheme":"STRIDE","key":"tampering"},{"scheme":"CWE","key":"CWE-345"},{"scheme":"OWASP","key":"API10:2023"}]"#,
        ),
        (
            "debug-errors-exposed",
            "Debug Error Detail Exposed",
            "Internet-exposed component returns stack traces or internal error detail.",
            "medium",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-209"},{"scheme":"OWASP","key":"API8:2023"}]"#,
        ),
        (
            "permissive-cors",
            "Permissive CORS Policy",
            "Internet-exposed component reflects a wildcard cross-origin policy.",
            "medium",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-942"},{"scheme":"OWASP","key":"API8:2023"}]"#,
        ),
        (
            "container-root-user",
            "Container Running as Root",
            "Workload process runs as the root user inside its container.",
            "high",
            "elevation-of-privilege",
            r#"[{"scheme":"STRIDE","key":"elevation-of-privilege"},{"scheme":"CWE","key":"CWE-250"}]"#,
        ),
        (
            "writable-root-filesystem",
            "Writable Container Root Filesystem",
            "Container root filesystem is writable, so a compromise can persist on disk.",
            "medium",
            "tampering",
            r#"[{"scheme":"STRIDE","key":"tampering"},{"scheme":"CWE","key":"CWE-732"}]"#,
        ),
        (
            "deprecated-version-exposed",
            "Deprecated Version Still Exposed",
            "A retired API version is still reachable from the internet.",
            "medium",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-1059"},{"scheme":"OWASP","key":"API9:2023"}]"#,
        ),
        (
            "missing-network-policy",
            "Missing Network Policy",
            "Workload records no network policy, so any reachable peer can call it.",
            "medium",
            "elevation-of-privilege",
            r#"[{"scheme":"STRIDE","key":"elevation-of-privilege"},{"scheme":"CWE","key":"CWE-923"}]"#,
        ),
        (
            "mutable-image-tag",
            "Mutable Container Image Tag",
            "Workload image is referenced by a mutable tag rather than a digest.",
            "medium",
            "tampering",
            r#"[{"scheme":"STRIDE","key":"tampering"},{"scheme":"CWE","key":"CWE-494"}]"#,
        ),
    ];
    for (library_id, name, description, severity, stride, taxonomy_json) in library {
        crate::sql!(
            "INSERT INTO threat_library_items (id, organization_id, project_id, library_id, name, description, severity, stride, taxonomy_json)
             VALUES (?, NULL, NULL, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(library_id)
        .bind(library_id)
        .bind(name)
        .bind(description)
        .bind(severity)
        .bind(stride)
        .bind(taxonomy_json)
        .execute(pool)
        .await?;
        crate::sql!(
            "UPDATE threat_library_items SET name=?, description=?, taxonomy_json=? WHERE library_id=? AND organization_id IS NULL",
        )
        .bind(name)
        .bind(description)
        .bind(taxonomy_json)
        .bind(library_id)
        .execute(pool)
        .await?;
    }

    crate::sql!(
        "INSERT INTO control_packs (id, organization_id, pack_id, version, name, status, immutable, created_at)
         VALUES ('cpack-core', NULL, 'core', '1.0.0', 'Core control pack', 'published', TRUE, ?) ON CONFLICT DO NOTHING",
    )
    .bind(&ts)
    .execute(pool)
    .await?;

    let controls = [
        (
            "authentication-required",
            "Require Authentication",
            "Require strong authentication on internet-exposed interfaces.",
            r#"[{"scheme":"CWE","key":"CWE-306"},{"scheme":"OWASP","key":"A07:2021"}]"#,
        ),
        (
            "encrypt-in-transit",
            "Encrypt Data in Transit",
            "Use TLS or equivalent for all trust-boundary crossings.",
            r#"[{"scheme":"CWE","key":"CWE-319"},{"scheme":"OWASP","key":"A02:2021"}]"#,
        ),
        (
            "authenticate-high-integrity",
            "Authenticate High-Integrity Flow",
            "Require channel authentication or a signature on flows marked high integrity.",
            r#"[{"scheme":"CWE","key":"CWE-345"}]"#,
        ),
        (
            "csrf-protection",
            "CSRF Protection",
            "Require anti-CSRF tokens on cookie-authenticated browser endpoints.",
            r#"[{"scheme":"CWE","key":"CWE-352"},{"scheme":"CAPEC","key":"CAPEC-62"}]"#,
        ),
        (
            "private-data-store",
            "Private Data Store",
            "Do not expose data stores on public networks.",
            r#"[{"scheme":"OWASP","key":"A01:2021"}]"#,
        ),
        (
            "non-privileged-workload",
            "Non-privileged Workload",
            "Do not run processes or workloads with extra authority or host-level capability.",
            r#"[{"scheme":"CWE","key":"CWE-250"}]"#,
        ),
        (
            "allowlist-mass-assignment",
            "Allowlist Mass Assignment",
            "Bind only an explicit allowlist of request fields onto domain objects.",
            r#"[{"scheme":"CWE","key":"CWE-915"}]"#,
        ),
        (
            "audit-logging",
            "Audit Logging",
            "Record authenticated actor, action, and object for security-relevant events.",
            r#"[{"scheme":"CWE","key":"CWE-778"}]"#,
        ),
        (
            "rate-limiting",
            "Rate Limiting",
            "Bound unauthenticated and authenticated request rates at internet-facing entry points.",
            r#"[{"scheme":"CWE","key":"CWE-770"}]"#,
        ),
        (
            "encrypt-at-rest",
            "Encrypt Data at Rest",
            "Enable encryption at rest for data stores and confirm the control with configuration evidence.",
            r#"[{"scheme":"CWE","key":"CWE-311"},{"scheme":"OWASP","key":"A02:2021"}]"#,
        ),
        (
            "place-in-trust-zone",
            "Place in Trust Zone",
            "Keep workloads, stores, and queues inside a VPC, cluster, or equivalent trust boundary.",
            r#"[{"scheme":"CWE","key":"CWE-668"}]"#,
        ),
        (
            "restrict-host-network",
            "Restrict Host Network",
            "Do not share the host network namespace with workloads unless a recorded exception exists.",
            r#"[{"scheme":"CWE","key":"CWE-668"}]"#,
        ),
        (
            "authorization-required",
            "Require Authorization",
            "Enforce object and function-level authorization after authentication on internet-exposed interfaces.",
            r#"[{"scheme":"CWE","key":"CWE-862"},{"scheme":"OWASP","key":"A01:2021"}]"#,
        ),
        (
            "object-level-authorization",
            "Check Object Ownership",
            "Resolve every object id from the authenticated subject instead of trusting a client-supplied id.",
            r#"[{"scheme":"CWE","key":"CWE-639"},{"scheme":"OWASP","key":"API1:2023"}]"#,
        ),
        (
            "function-level-authorization",
            "Check Function Privilege",
            "Gate privileged functions on the caller's role or entitlement, not only on being authenticated.",
            r#"[{"scheme":"CWE","key":"CWE-285"},{"scheme":"OWASP","key":"API5:2023"}]"#,
        ),
        (
            "tenant-isolation",
            "Isolate Tenants",
            "Scope every query to the caller's tenant so one tenant's identifier cannot reach another's record.",
            r#"[{"scheme":"CWE","key":"CWE-566"},{"scheme":"OWASP","key":"API1:2023"}]"#,
        ),
        (
            "secure-cookies",
            "Secure Cookies",
            "Set the Secure flag (and related cookie controls) on internet-facing application cookies.",
            r#"[{"scheme":"CWE","key":"CWE-614"}]"#,
        ),
        (
            "require-mtls",
            "Require Mutual TLS",
            "Require mutual TLS so service mesh identities cannot be spoofed in transit.",
            r#"[{"scheme":"CWE","key":"CWE-287"}]"#,
        ),
        (
            "isolate-restricted-data",
            "Isolate Restricted Data",
            "Keep restricted data off flow paths that touch internet-exposed components.",
            r#"[{"scheme":"OWASP","key":"A01:2021"}]"#,
        ),
        (
            "response-filtering",
            "Filter Response Fields",
            "Return only the object fields the caller is entitled to see, not the whole domain record.",
            r#"[{"scheme":"CWE","key":"CWE-213"},{"scheme":"OWASP","key":"API3:2023"}]"#,
        ),
        (
            "request-size-limit",
            "Bound Request Size",
            "Reject or truncate oversized request bodies and payloads at internet-exposed entry points.",
            r#"[{"scheme":"CWE","key":"CWE-770"},{"scheme":"OWASP","key":"API4:2023"}]"#,
        ),
        (
            "url-allowlist",
            "Allowlist Outbound URLs",
            "Resolve caller-supplied URLs only against an allowlist of schemes, hosts, and ports.",
            r#"[{"scheme":"CWE","key":"CWE-918"},{"scheme":"OWASP","key":"API7:2023"}]"#,
        ),
        (
            "validate-third-party-response",
            "Validate Third-Party Responses",
            "Validate the shape, schema, and integrity of a third-party API response before trusting it.",
            r#"[{"scheme":"CWE","key":"CWE-345"},{"scheme":"OWASP","key":"API10:2023"}]"#,
        ),

        (
            "require-mfa",
            "Require Multi-Factor Authentication",
            "Require a second factor for internet-facing authentication and refuse password-only sign-in.",
            r#"[{"scheme":"CWE","key":"CWE-308"},{"scheme":"OWASP","key":"A07:2021"}]"#,
        ),
        (
            "protect-admin-interface",
            "Protect Admin Interfaces",
            "Authenticate and authorize administrative surfaces; keep them off the public internet when possible.",
            r#"[{"scheme":"CWE","key":"CWE-306"},{"scheme":"OWASP","key":"A01:2021"}]"#,
        ),
        (
            "validate-input",
            "Validate Input",
            "Validate caller-supplied input against an explicit schema before use.",
            r#"[{"scheme":"CWE","key":"CWE-20"},{"scheme":"OWASP","key":"A03:2021"}]"#,
        ),
        (
            "restrict-egress",
            "Restrict Egress",
            "Deny egress by default and allow only declared destinations from the workload.",
            r#"[{"scheme":"CWE","key":"CWE-441"}]"#,
        ),

        (
            "suppress-debug-errors",
            "Suppress Debug Error Detail",
            "Return generic errors to callers and keep stack traces in server-side logs only.",
            r#"[{"scheme":"CWE","key":"CWE-209"},{"scheme":"OWASP","key":"API8:2023"}]"#,
        ),
        (
            "restrict-cors-origin",
            "Restrict CORS Origin",
            "Reflect only explicitly allowed origins instead of a wildcard cross-origin policy.",
            r#"[{"scheme":"CWE","key":"CWE-942"},{"scheme":"OWASP","key":"API8:2023"}]"#,
        ),
        (
            "non-root-user",
            "Run as a Non-Root User",
            "Run the workload process as an unprivileged user inside the container.",
            r#"[{"scheme":"CWE","key":"CWE-250"}]"#,
        ),
        (
            "readonly-root-filesystem",
            "Read-Only Root Filesystem",
            "Mount the container root filesystem read-only and write only to explicit volumes.",
            r#"[{"scheme":"CWE","key":"CWE-732"}]"#,
        ),
        (
            "retire-deprecated-version",
            "Retire Deprecated Versions",
            "Remove or gate a retired API version so it is no longer reachable from the internet.",
            r#"[{"scheme":"CWE","key":"CWE-1059"},{"scheme":"OWASP","key":"API9:2023"}]"#,
        ),
        (
            "network-policy",
            "Enforce a Network Policy",
            "Declare which peers may reach the workload, defaulting to deny.",
            r#"[{"scheme":"CWE","key":"CWE-923"}]"#,
        ),
        (
            "pin-image-digest",
            "Pin Image by Digest",
            "Reference the workload image by immutable digest rather than a mutable tag.",
            r#"[{"scheme":"CWE","key":"CWE-494"}]"#,
        ),
    ];
    for (control_id, name, description, taxonomy_json) in controls {
        let evidence_requirements = builtin_evidence_requirement(control_id);
        crate::sql!(
            "INSERT INTO controls (id, organization_id, pack_id, control_id, name, description, objective, implementation_guidance, verification_procedure, evidence_requirements, taxonomy_json, created_at)
             VALUES (?, NULL, 'core', ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(control_id)
        .bind(control_id)
        .bind(name)
        .bind(description)
        .bind(name)
        .bind(description)
        .bind("Review implementation evidence and configuration.")
        .bind(evidence_requirements)
        .bind(taxonomy_json)
        .bind(&ts)
        .execute(pool)
        .await?;
        crate::sql!(
            "UPDATE controls SET name=?, description=?, objective=?, implementation_guidance=?, verification_procedure=?, evidence_requirements=?, taxonomy_json=? WHERE control_id=? AND organization_id IS NULL",
        )
        .bind(name)
        .bind(description)
        .bind(name)
        .bind(description)
        .bind("Review implementation evidence and configuration.")
        .bind(evidence_requirements)
        .bind(taxonomy_json)
        .bind(control_id)
        .execute(pool)
        .await?;
    }

    Ok(())
}

async fn grant(pool: &DbPool, role_id: &str, keys: impl Iterator<Item = &str>) -> AppResult<()> {
    for key in keys {
        crate::sql!(
            "INSERT INTO role_permissions (role_id, permission_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(role_id)
        .bind(key)
        .execute(pool)
        .await?;
    }
    Ok(())
}
