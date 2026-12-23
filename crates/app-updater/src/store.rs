//! Pluggable persistence for settings and check state.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use parking_lot::Mutex;

/// Minimal key/value persistence required by [`Updater`](crate::Updater).
///
/// Services can implement this on top of an existing settings table, while
/// desktop / CLI apps can use the bundled [`FileStore`] or [`MemoryStore`].
pub trait StateStore: Send + Sync + 'static {
    fn get(&self, key: &str) -> Result<Option<String>, String>;
    fn set(&self, key: &str, value: &str) -> Result<(), String>;
}

/// JSON-file backed store, suitable for desktop apps and single-user tools.
#[derive(Debug, Clone)]
pub struct FileStore {
    path: PathBuf,
    io_lock: std::sync::Arc<Mutex<()>>,
}

impl FileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            io_lock: std::sync::Arc::new(Mutex::new(())),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_map(&self) -> Result<HashMap<String, String>, String> {
        let raw = match std::fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
            Err(e) => return Err(format!("读取更新状态文件失败：{e}")),
        };
        if raw.trim().is_empty() {
            return Ok(HashMap::new());
        }
        serde_json::from_str(&raw).map_err(|e| format!("解析更新状态文件失败：{e}"))
    }

    fn write_map(&self, map: &HashMap<String, String>) -> Result<(), String> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| format!("创建更新状态目录失败：{e}"))?;
        }
        let raw =
            serde_json::to_string_pretty(map).map_err(|e| format!("序列化更新状态失败：{e}"))?;
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, raw).map_err(|e| format!("写入更新状态文件失败：{e}"))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("替换更新状态文件失败：{e}"))
    }
}

impl StateStore for FileStore {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        let _guard = self.io_lock.lock();
        Ok(self.read_map()?.get(key).cloned())
    }

    fn set(&self, key: &str, value: &str) -> Result<(), String> {
        let _guard = self.io_lock.lock();
        let mut map = self.read_map()?;
        map.insert(key.to_string(), value.to_string());
        self.write_map(&map)
    }
}

/// In-memory store, useful for tests and ephemeral integrations.
#[derive(Debug, Default)]
pub struct MemoryStore {
    map: Mutex<HashMap<String, String>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl StateStore for MemoryStore {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        Ok(self.map.lock().get(key).cloned())
    }

    fn set(&self, key: &str, value: &str) -> Result<(), String> {
        self.map.lock().insert(key.to_string(), value.to_string());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_store_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileStore::new(dir.path().join("nested/update.json"));
        assert_eq!(store.get("missing").unwrap(), None);
        store
            .set("app_updater_state", r#"{"restart_required":true}"#)
            .unwrap();
        assert_eq!(
            store.get("app_updater_state").unwrap().as_deref(),
            Some(r#"{"restart_required":true}"#)
        );
        store.set("app_updater_auto_check", "false").unwrap();
        assert_eq!(
            store.get("app_updater_auto_check").unwrap().as_deref(),
            Some("false")
        );
    }

    #[test]
    fn memory_store_round_trip() {
        let store = MemoryStore::new();
        assert_eq!(store.get("k").unwrap(), None);
        store.set("k", "v").unwrap();
        assert_eq!(store.get("k").unwrap().as_deref(), Some("v"));
    }
}
