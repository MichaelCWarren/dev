//! Settings that apply to every secret provider, read from the base config only.

use std::time::Duration;

/// How long one `op` invocation may take. A biometric prompt takes seconds, and
/// the bound exists because a hidden prompt has no one to answer it. It applies
/// to each invocation, not to a whole batch.
pub const DEFAULT_OP_TIMEOUT: Duration = Duration::from_secs(30);

/// The base-config settings the secret providers need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretSettings {
    pub fallback: bool,
    pub op_timeout: Duration,
}

impl Default for SecretSettings {
    fn default() -> Self {
        SecretSettings {
            fallback: false,
            op_timeout: DEFAULT_OP_TIMEOUT,
        }
    }
}

/// `secrets.fallback`: a bool, or `None` when the value is not one.
pub fn parse_fallback(value: &serde_json::Value) -> Option<bool> {
    value.as_bool()
}

/// `secrets.opTimeoutSeconds`: whole seconds, at least 1, or `None`.
pub fn parse_op_timeout(value: &serde_json::Value) -> Option<Duration> {
    value
        .as_u64()
        .filter(|seconds| *seconds >= 1)
        .map(Duration::from_secs)
}
