//! Vulnerability detectors for Soroban smart contracts.

pub mod admin;
pub mod auth;
pub mod config;
pub mod constructor;
pub mod events;
pub mod key_collision;
pub mod overflow;
pub mod storage;
pub mod storage_sizing;
mod util;

pub use admin::UnprotectedAdminCheck;
pub use auth::MissingRequireAuthCheck;
pub use config::Config;
pub use constructor::PublicConstructorCheck;
pub use events::MissingEventEmissionCheck;
pub use key_collision::SymbolKeyCollisionCheck;
pub use overflow::UncheckedArithmeticCheck;
pub use storage::UnsafeStoragePatternsCheck;
pub use storage_sizing::LargeDataInInstanceStorageCheck;

use serde::Serialize;
use syn::File;

/// Severity of a finding.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
}

/// One issue reported by a check.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Finding {
    pub check_name: String,
    pub severity: Severity,
    pub file_path: String,
    pub line: usize,
    pub function_name: String,
    pub description: String,
}

/// A static analyzer check implemented against a parsed `syn::File`.
pub trait Check {
    fn name(&self) -> &str;
    fn run(&self, file: &File, source: &str) -> Vec<Finding>;
}

/// All checks executed by the analyzer (extend here as you add detectors).
///
/// Checks are **stateless and isolated**: implementations must not use shared mutable
/// static state or assume a particular invocation order. The analyzer runs each check
/// against the same parsed `syn::File` independently and concatenates `Finding`s.
///
/// If a [`Config`] is provided, checks that support configuration (e.g.
/// [`UnprotectedAdminCheck`]) will be initialised with the user-supplied settings.
pub fn default_checks(config: Option<&Config>) -> Vec<Box<dyn Check + Send + Sync>> {
    let admin_check = match config {
        Some(c) if !c.extra_sensitive_names.is_empty() => {
            let names = c.extra_sensitive_names.clone();
            UnprotectedAdminCheck::new().with_extra_names(names)
        }
        _ => UnprotectedAdminCheck::new(),
    };

    vec![
        Box::new(MissingRequireAuthCheck),
        Box::new(UncheckedArithmeticCheck),
        Box::new(admin_check),
        Box::new(UnsafeStoragePatternsCheck),
        Box::new(SymbolKeyCollisionCheck),
        Box::new(MissingEventEmissionCheck),
        Box::new(PublicConstructorCheck),
        Box::new(LargeDataInInstanceStorageCheck),
    ]
}
