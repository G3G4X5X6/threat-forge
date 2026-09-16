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

    let library = [
        (
            "missing-authentication",
            "Missing Authentication",
            "high",
            "spoofing",
        ),
        (
            "missing-encryption",
            "Missing Encryption in Transit",
            "medium",
            "information-disclosure",
        ),
        (
            "spoofing-entry",
            "Spoofing at System Entry",
            "high",
            "spoofing",
        ),
        (
            "boundary-crossing-unencrypted",
            "Unencrypted Trust Boundary Crossing",
            "high",
            "information-disclosure",
        ),
        (
            "missing-csrf-protection",
            "Missing CSRF Protection",
            "medium",
            "tampering",
        ),
        (
            "public-data-store",
            "Public Data Store",
            "high",
            "information-disclosure",
        ),
        (
            "privileged-workload",
            "Privileged Container Workload",
            "high",
            "elevation-of-privilege",
        ),
        ("mass-assignment", "Mass Assignment", "medium", "tampering"),
        (
            "missing-audit",
            "Missing Audit Logging",
            "medium",
            "repudiation",
        ),
        (
            "missing-rate-limit",
            "Missing Rate Limiting",
            "medium",
            "denial-of-service",
        ),
    ];
    for (library_id, name, severity, stride) in library {
        sqlx::query(
            "INSERT OR IGNORE INTO threat_library_items (id, organization_id, project_id, library_id, name, description, severity, stride, taxonomy_json)
             VALUES (?, NULL, NULL, ?, ?, ?, ?, ?, '[]')",
        )
        .bind(library_id)
        .bind(library_id)
        .bind(name)
        .bind(name)
        .bind(severity)
        .bind(stride)
        .execute(pool)
        .await?;
    }

    let controls = [
        (
            "authentication-required",
            "Require Authentication",
            "Require strong authentication on internet-exposed interfaces.",
        ),
        (
            "encrypt-in-transit",
            "Encrypt Data in Transit",
            "Use TLS or equivalent for all trust-boundary crossings.",
        ),
        (
            "csrf-protection",
            "CSRF Protection",
            "Require anti-CSRF tokens on cookie-authenticated browser endpoints.",
        ),
        (
            "private-data-store",
            "Private Data Store",
            "Do not expose data stores on public networks.",
        ),
        (
            "non-privileged-workload",
            "Non-privileged Workload",
            "Run containers without privileged mode or host namespace access.",
        ),
        (
            "allowlist-mass-assignment",
            "Allowlist Mass Assignment",
            "Bind only an explicit allowlist of request fields onto domain objects.",
        ),
        (
            "audit-logging",
            "Audit Logging",
            "Record authenticated actor, action, and object for security-relevant events.",
        ),
        (
            "rate-limiting",
            "Rate Limiting",
            "Bound unauthenticated and authenticated request rates at internet-facing entry points.",
        ),
    ];
    for (control_id, name, description) in controls {
        sqlx::query(
            "INSERT OR IGNORE INTO controls (id, organization_id, pack_id, control_id, name, description, objective, implementation_guidance, verification_procedure, taxonomy_json, created_at)
             VALUES (?, NULL, 'core', ?, ?, ?, ?, ?, ?, '[]', ?)",
        )
        .bind(control_id)
        .bind(control_id)
        .bind(name)
        .bind(description)
        .bind(name)
        .bind(description)
        .bind("Review implementation evidence and configuration.")
        .bind(&ts)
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
