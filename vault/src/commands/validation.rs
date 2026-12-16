//! `pvault validation-rules`: prints canonical validation limits and forbidden
//! child-env patterns as JSON on stdout (offline; no vault, daemon, or HOME).
//!
//! Used by `PvaultMenuBar.app` so GUI validation stays in sync with `pvaultd`.

use std::io::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::policy::presets::FORBIDDEN_ENV_PATTERNS;
use crate::vault::store::{MAX_NAME_LEN, MAX_SECRET_LEN, MIN_SECRET_LEN};
use crate::{ErrorCode, PvError, PvResult};

/// Canonical validation limits shared between the Rust broker and GUI clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationRules {
    pub secret_name_max_len: usize,
    pub secret_value_min_len: usize,
    pub secret_value_max_len: usize,
    pub env_name_max_len: usize,
    pub approver_name_max_len: usize,
    pub forbidden_env_patterns: Vec<String>,
}

/// Returns the active canonical validation rules.
pub fn current_rules() -> ValidationRules {
    ValidationRules {
        secret_name_max_len: MAX_NAME_LEN,
        secret_value_min_len: MIN_SECRET_LEN,
        secret_value_max_len: MAX_SECRET_LEN,
        env_name_max_len: 128,
        approver_name_max_len: 64,
        forbidden_env_patterns: FORBIDDEN_ENV_PATTERNS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    }
}

/// `pvault validation-rules` entry point.
pub fn run() -> PvResult<()> {
    let json = serde_json::to_string(&current_rules()).map_err(|e| {
        PvError::new(
            ErrorCode::IoError,
            format!("cannot serialize validation rules: {e}"),
        )
    })?;
    let mut out = io::stdout().lock();
    writeln!(out, "{json}")?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_rules_round_trip_and_match_constants() {
        let rules = current_rules();
        assert_eq!(rules.secret_name_max_len, MAX_NAME_LEN);
        assert_eq!(rules.secret_value_min_len, MIN_SECRET_LEN);
        assert_eq!(rules.secret_value_max_len, MAX_SECRET_LEN);
        assert_eq!(rules.env_name_max_len, 128);
        assert_eq!(rules.approver_name_max_len, 64);
        assert_eq!(
            rules.forbidden_env_patterns.len(),
            FORBIDDEN_ENV_PATTERNS.len()
        );
        assert!(rules.forbidden_env_patterns.iter().any(|p| p == "IFS"));
        assert!(rules
            .forbidden_env_patterns
            .iter()
            .any(|p| p == "BASH_FUNC_*"));

        let json = serde_json::to_string(&rules).unwrap();
        let back: ValidationRules = serde_json::from_str(&json).unwrap();
        assert_eq!(back, rules);
    }
}
