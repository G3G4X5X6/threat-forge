use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub bind: String,
    pub data_dir: PathBuf,
    pub database_url: String,
    pub db_max_connections: u32,
    pub dev: bool,
    pub session_ttl_hours: i64,
    /// Base64-encoded 32-byte key used to encrypt TOTP shared secrets at rest. Read from the
    /// environment only, never from the database or a checked-in file. When absent, MFA
    /// enrolment is refused rather than storing a plaintext secret.
    pub mfa_encryption_key: Option<String>,
}

impl AppConfig {
    pub fn load(
        bind: Option<String>,
        data_dir: Option<PathBuf>,
        database_url: Option<String>,
        dev: bool,
    ) -> Self {
        let data_dir = data_dir
            .or_else(|| std::env::var_os("THREAT_FORGE_HOME").map(PathBuf::from))
            .unwrap_or_else(dirs_fallback);
        let db_path = data_dir.join("data").join("threat-forge.db");
        let bind = bind
            .or_else(|| std::env::var("THREAT_FORGE_BIND").ok())
            .unwrap_or_else(|| "127.0.0.1:8080".to_string());
        let mfa_encryption_key = std::env::var("THREAT_FORGE_ENCRYPTION_KEY")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        let database_url = resolve_database_url(database_url, &db_path);
        let db_max_connections = std::env::var("THREAT_FORGE_DB_MAX_CONNECTIONS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(8)
            .max(1);
        Self {
            bind,
            database_url,
            db_max_connections,
            data_dir,
            dev,
            session_ttl_hours: 12,
            mfa_encryption_key,
        }
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        for rel in [
            "config",
            "data",
            "attachments",
            "reports",
            "plugins",
            "cache",
            "logs",
            "backups",
        ] {
            std::fs::create_dir_all(self.data_dir.join(rel))?;
        }
        Ok(())
    }

    pub fn is_postgres(&self) -> bool {
        let lower = self.database_url.to_ascii_lowercase();
        lower.starts_with("postgres://") || lower.starts_with("postgresql://")
    }
}

fn resolve_database_url(override_url: Option<String>, sqlite_path: &std::path::Path) -> String {
    let raw = override_url
        .or_else(|| std::env::var("DATABASE_URL").ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    match raw {
        Some(url) => {
            let lower = url.to_ascii_lowercase();
            if lower.starts_with("postgres://")
                || lower.starts_with("postgresql://")
                || lower.starts_with("sqlite:")
                || lower.starts_with("sqlite://")
            {
                url
            } else {
                panic!(
                    "DATABASE_URL must start with postgres://, postgresql://, or sqlite:; got {url}"
                );
            }
        }
        None => sqlite_url(sqlite_path),
    }
}

/// Build a `sqlite:` URL that survives `url::Url` parsing (required by sqlx `Any`) on Windows.
pub fn sqlite_url(path: &std::path::Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    // Absolute paths need an empty authority (`sqlite:///C:/...` or `sqlite:////var/...`).
    if std::path::Path::new(&*normalized).is_absolute()
        || (normalized.len() >= 2 && normalized.as_bytes()[1] == b':')
    {
        format!("sqlite:///{normalized}?mode=rwc")
    } else {
        format!("sqlite://{normalized}?mode=rwc")
    }
}

fn dirs_fallback() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".threat-forge-home")
}
