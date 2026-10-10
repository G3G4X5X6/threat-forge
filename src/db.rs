use std::borrow::Cow;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use sqlx::any::AnyPoolOptions;
use sqlx::AnyPool;

use crate::config::AppConfig;
use crate::error::{AppError, AppResult};

pub type DbPool = AnyPool;
pub type DbConnection = sqlx::AnyConnection;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

// 0 = unset/sqlite, 1 = sqlite, 2 = postgres. Atomic so tests can flip backends.
static BACKEND: AtomicU8 = AtomicU8::new(0);

pub fn set_backend(backend: Backend) {
    BACKEND.store(
        match backend {
            Backend::Sqlite => 1,
            Backend::Postgres => 2,
        },
        Ordering::SeqCst,
    );
}

pub fn backend() -> Backend {
    match BACKEND.load(Ordering::SeqCst) {
        2 => Backend::Postgres,
        _ => Backend::Sqlite,
    }
}

pub fn is_postgres() -> bool {
    backend() == Backend::Postgres
}

/// Rewrite `?` placeholders to `$1..$n` when talking to Postgres. SQLite keeps `?` unchanged.
/// Skips string literals and SQL comments so a `?` inside text is not rewritten.
pub fn translate(sql: &str) -> Cow<'_, str> {
    translate_for(backend(), sql)
}

pub fn translate_for(backend: Backend, sql: &str) -> Cow<'_, str> {
    if backend != Backend::Postgres {
        return Cow::Borrowed(sql);
    }
    let mut out = String::with_capacity(sql.len() + 8);
    let mut n: usize = 0;
    let bytes = sql.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        match c {
            '\'' => {
                out.push('\'');
                i += 1;
                while i < bytes.len() {
                    let ch = bytes[i] as char;
                    out.push(ch);
                    i += 1;
                    if ch == '\'' {
                        if i < bytes.len() && bytes[i] as char == '\'' {
                            out.push('\'');
                            i += 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            '"' => {
                out.push('"');
                i += 1;
                while i < bytes.len() {
                    let ch = bytes[i] as char;
                    out.push(ch);
                    i += 1;
                    if ch == '"' {
                        if i < bytes.len() && bytes[i] as char == '"' {
                            out.push('"');
                            i += 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            '-' if i + 1 < bytes.len() && bytes[i + 1] as char == '-' => {
                out.push('-');
                out.push('-');
                i += 2;
                while i < bytes.len() && bytes[i] as char != '\n' {
                    out.push(bytes[i] as char);
                    i += 1;
                }
            }
            '/' if i + 1 < bytes.len() && bytes[i + 1] as char == '*' => {
                out.push('/');
                out.push('*');
                i += 2;
                while i + 1 < bytes.len() {
                    if bytes[i] as char == '*' && bytes[i + 1] as char == '/' {
                        out.push('*');
                        out.push('/');
                        i += 2;
                        break;
                    }
                    out.push(bytes[i] as char);
                    i += 1;
                }
            }
            '?' => {
                n += 1;
                out.push('$');
                out.push_str(&n.to_string());
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    Cow::Owned(out)
}

#[macro_export]
macro_rules! sql {
    ($sql:expr $(,)?) => {
        sqlx::query($crate::db::translate($sql).as_ref())
    };
}

#[macro_export]
macro_rules! sql_as {
    ($ty:ty, $sql:expr $(,)?) => {
        sqlx::query_as::<_, $ty>($crate::db::translate($sql).as_ref())
    };
}

#[macro_export]
macro_rules! sql_scalar {
    ($ty:ty, $sql:expr $(,)?) => {
        sqlx::query_scalar::<_, $ty>($crate::db::translate($sql).as_ref())
    };
    ($sql:expr $(,)?) => {
        sqlx::query_scalar($crate::db::translate($sql).as_ref())
    };
}

pub async fn connect(config: &AppConfig) -> AppResult<DbPool> {
    config
        .ensure_dirs()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    sqlx::any::install_default_drivers();

    let backend = if config.is_postgres() {
        Backend::Postgres
    } else {
        Backend::Sqlite
    };
    set_backend(backend);

    let max_connections = config.db_max_connections;
    let url = config.database_url.clone();

    let pool = match backend {
        Backend::Sqlite => {
            let options = AnyPoolOptions::new()
                .max_connections(max_connections)
                .after_connect(|conn, _meta| {
                    Box::pin(async move {
                        sqlx::query("PRAGMA foreign_keys = ON")
                            .execute(&mut *conn)
                            .await?;
                        sqlx::query("PRAGMA busy_timeout = 8000")
                            .execute(&mut *conn)
                            .await?;
                        sqlx::query("PRAGMA journal_mode = WAL")
                            .execute(&mut *conn)
                            .await?;
                        Ok(())
                    })
                });
            options
                .connect(&url)
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?
        }
        Backend::Postgres => {
            let mut delay = Duration::from_millis(200);
            let mut last_err = None;
            let mut connected = None;
            for _ in 0..10 {
                match AnyPoolOptions::new()
                    .max_connections(max_connections)
                    .connect(&url)
                    .await
                {
                    Ok(pool) => {
                        connected = Some(pool);
                        break;
                    }
                    Err(err) => {
                        last_err = Some(err);
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(Duration::from_secs(5));
                    }
                }
            }
            connected.ok_or_else(|| {
                AppError::Internal(format!(
                    "failed to connect to postgres after retries: {}",
                    last_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "unknown".into())
                ))
            })?
        }
    };

    run_migrations(&pool, backend).await?;
    crate::seed::seed(&pool).await?;
    crate::application::v1::ensure_builtin_template(&pool).await?;
    crate::application::v1::seed_embedded_attack_catalog(&pool).await?;
    Ok(pool)
}

pub async fn open_path(db_path: &std::path::Path) -> AppResult<DbPool> {
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| AppError::Internal(e.to_string()))?;
    }
    let url = crate::config::sqlite_url(db_path);
    let config = AppConfig {
        bind: "127.0.0.1:0".into(),
        data_dir: db_path
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf(),
        database_url: url,
        db_max_connections: 8,
        dev: true,
        session_ttl_hours: 12,
        mfa_encryption_key: None,
    };
    set_backend(Backend::Sqlite);
    sqlx::any::install_default_drivers();
    let pool = AnyPoolOptions::new()
        .max_connections(8)
        .after_connect(|conn, _meta| {
            Box::pin(async move {
                sqlx::query("PRAGMA foreign_keys = ON")
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("PRAGMA busy_timeout = 8000")
                    .execute(&mut *conn)
                    .await?;
                sqlx::query("PRAGMA journal_mode = WAL")
                    .execute(&mut *conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&config.database_url)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    run_migrations(&pool, Backend::Sqlite).await?;
    crate::seed::seed(&pool).await?;
    crate::application::v1::ensure_builtin_template(&pool).await?;
    crate::application::v1::seed_embedded_attack_catalog(&pool).await?;
    let _ = config;
    Ok(pool)
}

async fn run_migrations(pool: &DbPool, backend: Backend) -> AppResult<()> {
    match backend {
        Backend::Sqlite => {
            sqlx::migrate!("./migrations")
                .run(pool)
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
        }
        Backend::Postgres => {
            sqlx::migrate!("./migrations/postgres")
                .run(pool)
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
        }
    }
    Ok(())
}

pub async fn sqlite_backup(src: &std::path::Path, dest: &std::path::Path) -> AppResult<()> {
    if is_postgres() {
        return Err(AppError::Validation(
            "sqlite backup is not available when DATABASE_URL points at postgres; use pg_dump"
                .into(),
        ));
    }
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
    if is_postgres() {
        return Err(AppError::Validation(
            "sqlite restore is not available when DATABASE_URL points at postgres; use pg_restore"
                .into(),
        ));
    }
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

    #[test]
    fn translate_rewrites_placeholders_for_postgres() {
        let sql = "SELECT * FROM t WHERE a=? AND b=? AND c='?' -- ?\nAND d=?";
        let out = translate_for(Backend::Postgres, sql);
        assert_eq!(
            out.as_ref(),
            "SELECT * FROM t WHERE a=$1 AND b=$2 AND c='?' -- ?\nAND d=$3"
        );
        assert!(matches!(
            translate_for(Backend::Sqlite, sql),
            Cow::Borrowed(_)
        ));
    }

    #[tokio::test]
    async fn backup_writes_checksum_and_restore_rejects_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.db");
        let backup = dir.path().join("backup.db");
        let dest = dir.path().join("restored.db");
        std::fs::write(&src, b"sqlite-bytes").unwrap();
        set_backend(Backend::Sqlite);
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
