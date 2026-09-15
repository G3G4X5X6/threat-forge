use std::path::PathBuf;

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub bind: String,
    pub data_dir: PathBuf,
    pub database_url: String,
    pub dev: bool,
    pub session_ttl_hours: i64,
}

impl AppConfig {
    pub fn load(bind: Option<String>, data_dir: Option<PathBuf>, dev: bool) -> Self {
        let data_dir = data_dir
            .or_else(|| std::env::var_os("THREAT_MODEL_HOME").map(PathBuf::from))
            .unwrap_or_else(dirs_fallback);
        let db_path = data_dir.join("data").join("threat-model.db");
        let bind = bind
            .or_else(|| std::env::var("THREAT_MODEL_BIND").ok())
            .unwrap_or_else(|| "127.0.0.1:8080".to_string());
        Self {
            bind,
            database_url: format!("sqlite://{}?mode=rwc", db_path.display()),
            data_dir,
            dev,
            session_ttl_hours: 12,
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
}

fn dirs_fallback() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(".threat-model-home")
}
