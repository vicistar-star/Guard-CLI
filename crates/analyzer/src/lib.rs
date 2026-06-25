//! Walk Rust sources, parse with `syn`, and run all registered checks.
//!
//! Each [`Check`](soroban_guard_checks::Check) runs independently on the same parsed file;
//! findings are concatenated with **no shared mutable state** between checks.

use soroban_guard_checks::{default_checks, Config, Finding};
use std::path::{Path, PathBuf};
use thiserror::Error;
use walkdir::WalkDir;

#[derive(Error, Debug)]
pub enum ScanError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Failed to parse {path}: {message}")]
    Parse { path: PathBuf, message: String },
    #[error("Failed to parse config: {0}")]
    ConfigParse(String),
}

fn load_config(root: &Path) -> Result<Option<Config>, ScanError> {
    let config_path = root.join("soroban-guard.toml");
    if !config_path.exists() {
        return Ok(None);
    }
    let content =
        std::fs::read_to_string(&config_path).map_err(|e| ScanError::Io(e))?;
    toml::from_str(&content)
        .map(Some)
        .map_err(|e| ScanError::ConfigParse(e.to_string()))
}

/// Recursively scan `.rs` files under `root` and aggregate findings from every check.
///
/// If `soroban-guard.toml` exists in `root`, its settings are loaded and merged into any
/// configurable checks (e.g. [`UnprotectedAdminCheck`](soroban_guard_checks::UnprotectedAdminCheck)).
pub fn scan_directory(root: &Path) -> Result<Vec<Finding>, ScanError> {
    let root = root.canonicalize()?;
    let config = load_config(&root)?;
    let checks = default_checks(config.as_ref());
    let mut findings = Vec::new();

    for entry in WalkDir::new(&root).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path
            .components()
            .any(|c| matches!(c.as_os_str().to_str(), Some("target" | ".git")))
        {
            continue;
        }
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }

        let content = std::fs::read_to_string(path)?;
        let syn_file = syn::parse_file(&content).map_err(|e| ScanError::Parse {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;

        let file_label = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string();

        for check in &checks {
            let mut from_check = check.run(&syn_file, &content);
            for f in &mut from_check {
                f.file_path = file_label.clone();
            }
            findings.extend(from_check);
        }
    }

    Ok(findings)
}
