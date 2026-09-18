use sqlx::SqlitePool;

use crate::domain::Permission;
use crate::engines::rule::builtin_rules;
use crate::error::AppResult;
use crate::ids::{new_id, now};

pub async fn seed(pool: &SqlitePool) -> AppResult<()> {
    let ts = now();
    for (key, description) in Permission::all_keys() {
        sqlx::query("INSERT OR IGNORE INTO permissions (id, key, description) VALUES (?, ?, ?)")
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
        sqlx::query(
            "INSERT OR IGNORE INTO roles (id, organization_id, name, description, is_system, created_at) VALUES (?, NULL, ?, ?, 1, ?)",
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
        "threat.review",
        "risk.override",
        "control.verify",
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
    ];
    let viewer = ["project.read", "model.read", "audit.read"];

    grant(pool, "role-owner", owner_all.iter().map(|(k, _)| *k)).await?;
    grant(pool, "role-admin", owner_all.iter().map(|(k, _)| *k)).await?;
    grant(pool, "role-security-engineer", engineer.into_iter()).await?;
    grant(pool, "role-member", member.into_iter()).await?;
    grant(pool, "role-viewer", viewer.into_iter()).await?;

    sqlx::query(
        "INSERT OR IGNORE INTO risk_models (id, organization_id, name, version, definition_json, is_default, created_at)
         VALUES ('risk-5x5', NULL, 'Default 5x5', '1.0.0', ?, 1, ?)",
    )
    .bind(r#"{"likelihood":[1,2,3,4,5],"impact":[1,2,3,4,5]}"#)
    .bind(&ts)
    .execute(pool)
    .await?;

    sqlx::query(
        "INSERT OR IGNORE INTO rule_packs (id, organization_id, pack_id, name, version, status, immutable, created_at)
         VALUES ('pack-core', NULL, 'core', 'Core + STRIDE + API', '1.0.0', 'published', 1, ?)",
    )
    .bind(&ts)
    .execute(pool)
    .await?;
    for (id, pack_id, name) in [
        ("pack-web", "web", "Web application"),
        ("pack-api", "api", "API"),
        ("pack-cloud", "cloud", "Cloud native"),
        ("pack-container", "container", "Container / Kubernetes"),
    ] {
        sqlx::query(
            "INSERT OR IGNORE INTO rule_packs (id, organization_id, pack_id, name, version, status, immutable, created_at)
             VALUES (?, NULL, ?, ?, '1.0.0', 'published', 1, ?)",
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
        sqlx::query(
            "INSERT OR IGNORE INTO rule_versions (id, organization_id, pack_id, rule_id, version, name, status, yaml_text, created_at)
             VALUES (?, NULL, ?, ?, ?, ?, 'published', ?, ?)",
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
        ("OWASP", "A01:2021", "Broken Access Control", None),
        ("OWASP", "A02:2021", "Cryptographic Failures", None),
        ("OWASP", "A04:2021", "Insecure Design", None),
        ("OWASP", "A05:2021", "Security Misconfiguration", None),
        (
            "OWASP",
            "A07:2021",
            "Identification and Authentication Failures",
            None,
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
        sqlx::query(
            "INSERT OR IGNORE INTO taxonomy_items (id, organization_id, scheme, key, name, description)
             VALUES (?, NULL, ?, ?, ?, ?)",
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
            r#"[{"scheme":"STRIDE","key":"spoofing"},{"scheme":"CWE","key":"CWE-306"},{"scheme":"OWASP","key":"A07:2021"}]"#,
        ),
        (
            "missing-encryption",
            "Missing Encryption in Transit",
            "Missing Encryption in Transit",
            "medium",
            "information-disclosure",
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-319"},{"scheme":"OWASP","key":"A02:2021"}]"#,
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
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"CWE","key":"CWE-319"},{"scheme":"OWASP","key":"A02:2021"}]"#,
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
            r#"[{"scheme":"STRIDE","key":"information-disclosure"},{"scheme":"OWASP","key":"A01:2021"}]"#,
        ),
        (
            "privileged-workload",
            "Privileged Workload",
            "Process or workload running with extra authority.",
            "high",
            "elevation-of-privilege",
            r#"[{"scheme":"STRIDE","key":"elevation-of-privilege"},{"scheme":"CWE","key":"CWE-250"},{"scheme":"CAPEC","key":"CAPEC-233"}]"#,
        ),
        (
            "mass-assignment",
            "Mass Assignment",
            "Mass Assignment",
            "medium",
            "tampering",
            r#"[{"scheme":"STRIDE","key":"tampering"},{"scheme":"CWE","key":"CWE-915"},{"scheme":"OWASP","key":"A04:2021"}]"#,
        ),
        (
            "missing-audit",
            "Missing Audit Logging",
            "Missing Audit Logging",
            "medium",
            "repudiation",
            r#"[{"scheme":"STRIDE","key":"repudiation"},{"scheme":"CWE","key":"CWE-778"}]"#,
        ),
        (
            "missing-rate-limit",
            "Missing Rate Limiting",
            "Missing Rate Limiting",
            "medium",
            "denial-of-service",
            r#"[{"scheme":"STRIDE","key":"denial-of-service"},{"scheme":"CWE","key":"CWE-770"}]"#,
        ),
    ];
    for (library_id, name, description, severity, stride, taxonomy_json) in library {
        sqlx::query(
            "INSERT OR IGNORE INTO threat_library_items (id, organization_id, project_id, library_id, name, description, severity, stride, taxonomy_json)
             VALUES (?, NULL, NULL, ?, ?, ?, ?, ?, ?)",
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
        sqlx::query(
            "UPDATE threat_library_items SET name=?, description=?, taxonomy_json=? WHERE library_id=? AND organization_id IS NULL",
        )
        .bind(name)
        .bind(description)
        .bind(taxonomy_json)
        .bind(library_id)
        .execute(pool)
        .await?;
    }

    sqlx::query(
        "INSERT OR IGNORE INTO control_packs (id, organization_id, pack_id, version, name, status, immutable, created_at)
         VALUES ('cpack-core', NULL, 'core', '1.0.0', 'Core control pack', 'published', 1, ?)",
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
    ];
    for (control_id, name, description, taxonomy_json) in controls {
        sqlx::query(
            "INSERT OR IGNORE INTO controls (id, organization_id, pack_id, control_id, name, description, objective, implementation_guidance, verification_procedure, taxonomy_json, created_at)
             VALUES (?, NULL, 'core', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(control_id)
        .bind(control_id)
        .bind(name)
        .bind(description)
        .bind(name)
        .bind(description)
        .bind("Review implementation evidence and configuration.")
        .bind(taxonomy_json)
        .bind(&ts)
        .execute(pool)
        .await?;
        sqlx::query(
            "UPDATE controls SET name=?, description=?, taxonomy_json=? WHERE control_id=? AND organization_id IS NULL",
        )
        .bind(name)
        .bind(description)
        .bind(taxonomy_json)
        .bind(control_id)
        .execute(pool)
        .await?;
    }

    Ok(())
}

async fn grant(
    pool: &SqlitePool,
    role_id: &str,
    keys: impl Iterator<Item = &str>,
) -> AppResult<()> {
    for key in keys {
        sqlx::query(
            "INSERT OR IGNORE INTO role_permissions (role_id, permission_id) VALUES (?, ?)",
        )
        .bind(role_id)
        .bind(key)
        .execute(pool)
        .await?;
    }
    Ok(())
}
