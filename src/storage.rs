use std::path::PathBuf;

use crate::error::{AppError, AppResult};

pub trait StorageBackend: Send + Sync {
    fn put(&self, relative: &str, bytes: &[u8]) -> AppResult<()>;
    fn get(&self, relative: &str) -> AppResult<Vec<u8>>;
}

#[derive(Clone, Debug)]
pub struct LocalStorage {
    root: PathBuf,
}

impl LocalStorage {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn resolve(&self, relative: &str) -> AppResult<PathBuf> {
        if relative.contains("..") || relative.starts_with('/') || relative.contains('\\') {
            return Err(AppError::BadRequest("invalid storage path".into()));
        }
        Ok(self.root.join(relative))
    }
}

impl StorageBackend for LocalStorage {
    fn put(&self, relative: &str, bytes: &[u8]) -> AppResult<()> {
        let path = self.resolve(relative)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| AppError::Internal(e.to_string()))?;
        }
        std::fs::write(path, bytes).map_err(|e| AppError::Internal(e.to_string()))
    }

    fn get(&self, relative: &str) -> AppResult<Vec<u8>> {
        let path = self.resolve(relative)?;
        std::fs::read(path).map_err(|_| AppError::NotFound("storage object".into()))
    }
}
