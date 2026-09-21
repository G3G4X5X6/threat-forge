use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::SqlitePool;

use crate::config::AppConfig;
use crate::error::{AppError, AppResult};

pub async fn connect(config: &AppConfig) -> AppResult<SqlitePool> {
    config
        .ensure_dirs()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let db_path = config.data_dir.join("data").join("threat-forge.db");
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
    crate::application::v1::seed_embedded_attack_catalog(&pool).await?;
    Ok(pool)
}

pub async fn sqlite_backup(src: &std::path::Path, dest: &std::path::Path) -> AppResult<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(|e| AppError::Internal(e.to_string()))?;
    }
    std::fs::copy(src, dest).map_err(|e| AppError::Internal(e.to_string()))?;
    let digest = sha256_file(dest)?;
    let checksum_path = checksum_sidecar(dest);
    std::fs::write(&checksum_path, format!("{digest}\n"))
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(())
}

pub async fn sqlite_restore_verified(
    src: &std::path::Path,
    dest: &std::path::Path,
) -> AppResult<()> {
    let checksum_path = checksum_sidecar(src);
    if checksum_path.is_file() {
        let expected = std::fs::read_to_string(&checksum_path)
            .map_err(|e| AppError::Internal(e.to_string()))?
            .trim()
            .to_string();
        let actual = sha256_file(src)?;
        if expected != actual {
            return Err(AppError::Validation(format!(
                "backup checksum mismatch for {}",
                src.display()
            )));
        }
    }
    sqlite_backup(src, dest).await
}

fn checksum_sidecar(path: &std::path::Path) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".sha256");
    std::path::PathBuf::from(s)
}

fn sha256_file(path: &std::path::Path) -> AppResult<String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).map_err(|e| AppError::Internal(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn backup_writes_checksum_and_restore_rejects_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.db");
        let backup = dir.path().join("backup.db");
        let dest = dir.path().join("restored.db");
        std::fs::write(&src, b"sqlite-bytes").unwrap();
        sqlite_backup(&src, &backup).await.unwrap();
        let checksum = std::fs::read_to_string(format!("{}.sha256", backup.display())).unwrap();
        assert_eq!(checksum.trim().len(), 64);
        sqlite_restore_verified(&backup, &dest).await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"sqlite-bytes");
        std::fs::write(&backup, b"tampered").unwrap();
        let err = sqlite_restore_verified(&backup, &dest).await.unwrap_err();
        assert!(
            err.to_string().contains("checksum"),
            "expected checksum error, got {err}"
        );
    }
}
