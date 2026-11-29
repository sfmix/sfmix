//! Load/save helpers for the JSON state files the background tasks persist
//! (PeeringDB cache, MAC-table store, discovered-neighbor store).

use std::path::Path;

use anyhow::{Context, Result};
use serde::{de::DeserializeOwned, Serialize};
use tracing::{info, warn};

/// Read and parse a JSON state file. A missing file, a read error, or a parse
/// error all yield `None` (logged; the caller starts fresh). `label` names the
/// file in log lines, e.g. "MAC-table store".
pub(crate) fn load<T: DeserializeOwned>(path: &Path, label: &str) -> Option<T> {
    match std::fs::read_to_string(path) {
        Ok(contents) => match serde_json::from_str(&contents) {
            Ok(value) => Some(value),
            Err(e) => {
                warn!("Failed to parse {label} {}: {e}", path.display());
                None
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            info!("No {label} at {}, starting fresh", path.display());
            None
        }
        Err(e) => {
            warn!("Failed to read {label} {}: {e}", path.display());
            None
        }
    }
}

/// Write `value` as pretty JSON, atomically (temp file + rename), creating the
/// parent directory if needed.
pub(crate) fn save_atomic<T: Serialize>(path: &Path, value: &T, label: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {label} directory {}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    let json = serde_json::to_string_pretty(value).with_context(|| format!("serializing {label}"))?;
    std::fs::write(&tmp, &json).with_context(|| format!("writing temp file {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn round_trip_creates_parent_and_leaves_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("state.json");
        let value = BTreeMap::from([("a".to_string(), 1u32), ("b".to_string(), 2)]);
        save_atomic(&path, &value, "test store").unwrap();
        assert!(!path.with_extension("tmp").exists());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), serde_json::to_string_pretty(&value).unwrap());
        assert_eq!(load::<BTreeMap<String, u32>>(&path, "test store"), Some(value));
    }

    #[test]
    fn missing_or_corrupt_file_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        assert_eq!(load::<Vec<u32>>(&path, "test store"), None);
        std::fs::write(&path, "{not json").unwrap();
        assert_eq!(load::<Vec<u32>>(&path, "test store"), None);
    }
}
