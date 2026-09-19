use std::path::PathBuf;

use crate::error::{AppError, AppResult};

pub trait StorageBackend: Send + Sync {
    fn put(&self, relative: &str, bytes: &[u8]) -> AppResult<()>;
    fn get(&self, relative: &str) -> AppResult<Vec<u8>>;
    /// Remove an object. An object that is already gone is not an error, so a caller cleaning up
    /// after a partial failure can retry the removal.
    fn delete(&self, relative: &str) -> AppResult<()>;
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

    fn delete(&self, relative: &str) -> AppResult<()> {
        let path = self.resolve(relative)?;
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(AppError::Internal(err.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_removes_the_object_and_tolerates_a_missing_one() {
        let dir = tempfile::tempdir().unwrap();
        let storage = LocalStorage::new(dir.path().to_path_buf());
        storage.put("org/model/file.bin", b"bytes").unwrap();
        assert_eq!(storage.get("org/model/file.bin").unwrap(), b"bytes");

        storage.delete("org/model/file.bin").unwrap();
        assert!(storage.get("org/model/file.bin").is_err());
        // Removing it again is not an error, so cleanup can be retried.
        storage.delete("org/model/file.bin").unwrap();
    }

    #[test]
    fn delete_rejects_a_traversing_path() {
        let dir = tempfile::tempdir().unwrap();
        let storage = LocalStorage::new(dir.path().join("attachments"));
        assert!(storage.delete("../outside.bin").is_err());
        assert!(storage.delete("/absolute.bin").is_err());
    }
}
