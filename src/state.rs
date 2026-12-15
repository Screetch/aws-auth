//! Remembers when each set of temporary credentials expires.
//!
//! The state is a cache: when it is missing or unreadable, the tool simply
//! asks for a new MFA code. AWS has the last word on whether credentials are
//! still valid, so a stale date can only cost one refused call.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    profiles: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// Expiration as seconds since the Unix epoch.
    pub expires_at: i64,
}

/// `state.toml` next to the default configuration file, i.e.
/// `~/.config/aws-auth/state.toml`.
pub fn default_path() -> Result<PathBuf> {
    Ok(crate::config::default_path()?.with_file_name("state.toml"))
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

impl State {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|text| toml::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string(self).context("cannot serialize state")?;
        crate::credentials_file::write_atomic(path, &text)
    }

    pub fn get(&self, profile: &str) -> Option<&Entry> {
        self.profiles.get(profile)
    }

    pub fn set(&mut self, profile: &str, entry: Entry) {
        self.profiles.insert(profile.to_string(), entry);
    }
}

/// Human readable time span, e.g. `11h 58m`, `43m` or `under 1m`.
pub fn format_remaining(secs: i64) -> String {
    let minutes = secs / 60;
    match (minutes / 60, minutes % 60) {
        (0, 0) => "under 1m".to_string(),
        (0, m) => format!("{m}m"),
        (h, m) => format!("{h}h {m:02}m"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_through_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("state.toml");
        let entry = Entry {
            expires_at: 1_800_000_000,
        };

        let mut state = State::default();
        state.set("staging", entry.clone());
        state.save(&path).unwrap();

        let loaded = State::load(&path);
        assert_eq!(loaded.get("staging"), Some(&entry));
        assert_eq!(loaded.get("production"), None);
    }

    #[test]
    fn missing_or_corrupt_state_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            State::load(&dir.path().join("absent.toml"))
                .get("x")
                .is_none()
        );

        let corrupt = dir.path().join("corrupt.toml");
        std::fs::write(&corrupt, "not [valid toml").unwrap();
        assert!(State::load(&corrupt).get("x").is_none());
    }

    #[test]
    fn formats_remaining_time() {
        assert_eq!(format_remaining(43_200), "12h 00m");
        assert_eq!(format_remaining(43_080), "11h 58m");
        assert_eq!(format_remaining(2_640), "44m");
        assert_eq!(format_remaining(59), "under 1m");
    }
}
