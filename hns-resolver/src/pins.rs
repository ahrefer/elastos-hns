//! Local trust-on-first-use pins: name -> (did, last seq, last cap).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub did: String,
    /// None for legacy records whose signature status was not stored.
    #[serde(default)]
    pub signed: Option<bool>,
    pub seq: Option<u64>,
    pub cap: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
}

impl Pin {
    pub fn was_signed(&self) -> bool {
        // Older versions only persisted the sequence. Fail closed on ambiguity.
        self.signed.unwrap_or(self.seq.is_some())
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PinStore {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub pins: BTreeMap<String, Pin>,
}

impl PinStore {
    pub fn load(path: &Path) -> std::io::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self { version: 1, ..Default::default() }),
            Err(e) => Err(e),
        }
    }

    /// Hold this guard across load, resolution and save for shared CLI stores.
    pub fn lock(path: &Path) -> std::io::Result<std::fs::File> {
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let mut name = path.as_os_str().to_owned();
        name.push(".lock");
        let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(name)?;
        file.lock()?;
        Ok(file)
    }

    /// Atomic write (temp file + rename).
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir)?;
            }
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(format!(".{}.tmp", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        let result = (|| {
            f.write_all(serde_json::to_string_pretty(self)?.as_bytes())?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, path)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }
}
