//! Database integrity checks that do not need the HTTP surface.

use tempfile::TempDir;
use threat_forge::db;

async fn fresh_pool() -> (TempDir, threat_forge::db::DbPool) {
    let dir = tempfile::tempdir().unwrap();
    let pool = db::open_path(&dir.path().join("schema.db")).await.unwrap();
    (dir, pool)
}

async fn table_exists(pool: &threat_forge::db::DbPool, table: &str) -> bool {
    let count: i64 = threat_forge::sql_scalar!(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?"
    )
    .bind(table)
    .fetch_one(pool)
    .await
    .unwrap();
    count > 0
}

/// `relationships` and `integrations` were created in 0001, never populated, and are dropped by
/// 0017. This fails if a migration or seed reintroduces them without the code that would use them.
#[tokio::test]
async fn migrations_do_not_carry_dead_tables() {
    let (_dir, pool) = fresh_pool().await;
    for table in ["relationships", "integrations"] {
        assert!(
            !table_exists(&pool, table).await,
            "`{table}` is dead schema and should not exist"
        );
    }
}

#[tokio::test]
async fn fresh_schema_applies_cleanly() {
    let (_dir, pool) = fresh_pool().await;

    let integrity: String = threat_forge::sql_scalar!("PRAGMA integrity_check")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(integrity, "ok");

    let violations = threat_forge::sql!("PRAGMA foreign_key_check")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(
        violations.is_empty(),
        "seeded data violates a foreign key: {} row(s)",
        violations.len()
    );
}

/// Teams are an organizational roster, not a permission scope (docs/20 names exactly three
/// authorization sources). The role column copied the shape of the scoped membership tables without
/// a scope to bind to, so it is gone; this fails if a migration or model brings it back.
#[tokio::test]
async fn team_membership_carries_no_role() {
    let (_dir, pool) = fresh_pool().await;
    let columns: Vec<String> =
        threat_forge::sql_scalar!("SELECT name FROM pragma_table_info('team_members')")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert!(
        !columns.iter().any(|column| column == "role_id"),
        "team_members should be a plain roster, found columns {columns:?}"
    );
    assert!(
        columns.iter().any(|column| column == "user_id"),
        "{columns:?}"
    );
}

#[test]
fn postgres_migration_versions_match_sqlite() {
    let sqlite: std::collections::BTreeSet<_> = std::fs::read_dir("migrations")
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("sql"))
        .map(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .split('_')
                .next()
                .unwrap()
                .to_string()
        })
        .collect();
    let postgres: std::collections::BTreeSet<_> = std::fs::read_dir("migrations/postgres")
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("sql"))
        .map(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .split('_')
                .next()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(
        sqlite, postgres,
        "migrations/ and migrations/postgres/ must share the same version numbers"
    );
}

/// The tables the application reads and writes must all exist after migrating, so a renamed or
/// dropped table is caught here rather than at the first request that touches it.
#[tokio::test]
async fn core_tables_exist_after_migrating() {
    let (_dir, pool) = fresh_pool().await;
    let expected = [
        "organizations",
        "users",
        "sessions",
        "api_tokens",
        "projects",
        "threat_models",
        "threat_model_members",
        "model_revisions",
        "model_snapshots",
        "architecture_elements",
        "data_flows",
        "trust_boundaries",
        "boundary_memberships",
        "assets",
        "data_objects",
        "threat_candidates",
        "threats",
        "threat_scenarios",
        "risks",
        "risk_treatments",
        "controls",
        "control_implementations",
        "threat_controls",
        "verifications",
        "evidence",
        "findings",
        "remediation_tasks",
        "references_table",
        "taxonomy_items",
        "attack_catalog",
        "threat_library_items",
        "rule_packs",
        "rule_versions",
        "analysis_runs",
        "analysis_results",
        "rule_exceptions",
        "jobs",
        "audit_events",
        "import_drafts",
        "storage_objects",
        "model_comments",
        "user_mfa",
        "user_mfa_recovery_codes",
        "mfa_challenges",
    ];

    let mut missing = Vec::new();
    for table in expected {
        if !table_exists(&pool, table).await {
            missing.push(table);
        }
    }
    assert!(
        missing.is_empty(),
        "missing tables after migrating: {missing:?}"
    );
}
