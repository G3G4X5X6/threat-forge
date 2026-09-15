use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::SqlitePool;

use crate::config::AppConfig;
use crate::error::{AppError, AppResult};

pub async fn connect(config: &AppConfig) -> AppResult<SqlitePool> {
    config
        .ensure_dirs()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let db_path = config.data_dir.join("data").join("threat-model.db");
    open_path(&db_path).await
}

pub async fn open_path(db_path: &std::path::Path) -> AppResult<SqlitePool> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| AppError::Internal(e.to_string()))?;
    }
    let options = SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(8));
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await?;
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&pool)
        .await?;
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    crate::seed::seed(&pool).await?;
    crate::application::v1::ensure_builtin_template(&pool).await?;
    Ok(pool)
}

pub async fn sqlite_backup(src: &std::path::Path, dest: &std::path::Path) -> AppResult<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| AppError::Internal(e.to_string()))?;
    }
    std::fs::copy(src, dest).map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(())
}
