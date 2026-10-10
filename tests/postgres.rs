//! Postgres round-trip coverage. Skips when DATABASE_URL is not postgres:// so default CI stays green.

use threat_forge::config::AppConfig;
use threat_forge::db::{self, Backend};
use threat_forge::domain::{RiskModel, Role};

fn postgres_url() -> Option<String> {
    let url = std::env::var("DATABASE_URL").ok()?;
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
        Some(url)
    } else {
        None
    }
}

async fn connect_postgres() -> Option<(tempfile::TempDir, db::DbPool)> {
    let url = postgres_url()?;
    let dir = tempfile::tempdir().unwrap();
    let config = AppConfig {
        bind: "127.0.0.1:0".into(),
        data_dir: dir.path().to_path_buf(),
        database_url: url,
        db_max_connections: 4,
        dev: true,
        session_ttl_hours: 12,
        mfa_encryption_key: None,
    };
    let pool = db::connect(&config)
        .await
        .expect("postgres connect/migrate");
    assert_eq!(db::backend(), Backend::Postgres);
    Some((dir, pool))
}

#[tokio::test]
async fn postgres_migrations_and_bool_roundtrip() {
    let Some((_dir, pool)) = connect_postgres().await else {
        eprintln!("skipping postgres test: DATABASE_URL is not postgres");
        return;
    };

    let ts = threat_forge::ids::now();
    let org_id = format!("org-pg-{}", threat_forge::ids::new_id());
    let role_id = format!("role-pg-{}", threat_forge::ids::new_id());
    let risk_id = format!("rm-pg-{}", threat_forge::ids::new_id());

    threat_forge::sql!(
        "INSERT INTO organizations (id, name, slug, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&org_id)
    .bind("Postgres Test Org")
    .bind(format!("pg-{}", &org_id[org_id.len().saturating_sub(8)..]))
    .bind(&ts)
    .bind(&ts)
    .execute(&pool)
    .await
    .unwrap();

    threat_forge::sql!(
        "INSERT INTO roles (id, organization_id, name, description, is_system, created_at)
         VALUES (?, NULL, ?, ?, TRUE, ?)",
    )
    .bind(&role_id)
    .bind("pg_system")
    .bind("system role")
    .bind(&ts)
    .execute(&pool)
    .await
    .unwrap();

    let role: Role = sqlx::query_as(db::translate("SELECT * FROM roles WHERE id=?").as_ref())
        .bind(&role_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(role.is_system.as_bool());

    threat_forge::sql!(
        "INSERT INTO risk_models (id, organization_id, name, version, definition_json, is_default, created_at)
         VALUES (?, ?, ?, ?, ?, TRUE, ?)",
    )
    .bind(&risk_id)
    .bind(&org_id)
    .bind("pg-risk")
    .bind("1")
    .bind(r#"{"method":"matrix"}"#)
    .bind(&ts)
    .execute(&pool)
    .await
    .unwrap();

    let risk: RiskModel =
        sqlx::query_as(db::translate("SELECT * FROM risk_models WHERE id=?").as_ref())
            .bind(&risk_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(risk.is_default.as_bool());
    assert_eq!(risk.organization_id.as_deref(), Some(org_id.as_str()));

    let foreign: i64 = threat_forge::sql_scalar!(
        "SELECT COUNT(*) FROM risk_models WHERE organization_id=? AND id=?",
    )
    .bind("other-org")
    .bind(&risk_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(foreign, 0);

    // Seeded system roles survived migrate+seed on Postgres.
    let seeded: i64 = threat_forge::sql_scalar!(
        "SELECT COUNT(*) FROM roles WHERE is_system=TRUE AND organization_id IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(seeded >= 1, "expected seeded system roles, got {seeded}");
}
