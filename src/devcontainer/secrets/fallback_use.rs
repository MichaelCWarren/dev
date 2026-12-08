//! What the registry reports about the fallback: which secrets came from the
//! saved copy and which store problems it met. None of it holds a value or a
//! reference body, so every line is safe to print.

use super::SecretValue;

/// One secret served from the saved copy because its provider failed.
#[derive(Debug, Clone, PartialEq)]
pub struct FallbackUse {
    pub key: String,
    pub provider: String,
    pub saved_at: u64,
    pub reason: String,
}

impl FallbackUse {
    fn warning(&self) -> String {
        format!(
            "Warning: secret `{}` is using the value saved {} because provider `{}` failed: {}",
            self.key,
            format_local_time(self.saved_at),
            self.provider,
            self.reason
        )
    }
}

/// Every fallback use and store problem of one resolve.
#[derive(Debug, Default, Clone)]
pub struct FallbackReport {
    pub uses: Vec<FallbackUse>,
    /// Full `Warning: ` lines.
    pub store_warnings: Vec<String>,
}

impl FallbackReport {
    pub fn warnings(&self) -> Vec<String> {
        self.store_warnings
            .iter()
            .cloned()
            .chain(self.uses.iter().map(FallbackUse::warning))
            .collect()
    }

    pub(crate) fn warn_store(&mut self, message: impl std::fmt::Display) {
        self.store_warnings.push(format!("Warning: {message}"));
    }
}

/// The resolved values, in `refs` order, and what the fallback did.
#[derive(Debug)]
pub struct Resolution {
    pub values: Vec<(String, SecretValue)>,
    pub report: FallbackReport,
}

/// `YYYY-MM-DD HH:MM` in the host's local zone.
pub(crate) fn format_local_time(unix_secs: u64) -> String {
    local_parts(unix_secs).unwrap_or_else(|| format!("unix time {unix_secs}"))
}

fn local_parts(unix_secs: u64) -> Option<String> {
    let seconds = libc::time_t::try_from(unix_secs).ok()?;
    // SAFETY: `tm` is plain data, so all-zero is a valid value, and
    // `localtime_r` only writes through the pointer it is given.
    let parts = unsafe {
        let mut parts: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&seconds, &mut parts).is_null() {
            return None;
        }
        parts
    };
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        parts.tm_year + 1900,
        parts.tm_mon + 1,
        parts.tm_mday,
        parts.tm_hour,
        parts.tm_min
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn used() -> FallbackUse {
        FallbackUse {
            key: "TOKEN".into(),
            provider: "op".into(),
            saved_at: 1_782_000_000,
            reason: "op is not signed in".into(),
        }
    }

    /// Local versus UTC cannot be pinned without mutating `TZ`, which is
    /// unsafe in edition 2024 and races other tests, so only the shape and the
    /// zone-independent date prefix are checked.
    #[test]
    fn local_time_has_the_expected_shape() {
        let text = format_local_time(1_782_000_000);
        let bytes = text.as_bytes();
        assert_eq!(bytes.len(), 16, "{text}");
        assert!(text.starts_with("2026-06-"), "{text}");
        assert_eq!(
            (bytes[4], bytes[7], bytes[10], bytes[13]),
            (b'-', b'-', b' ', b':')
        );
        assert!(
            text.bytes()
                .enumerate()
                .all(|(i, b)| [4, 7, 10, 13].contains(&i) || b.is_ascii_digit()),
            "{text}"
        );
    }

    #[test]
    fn an_unrepresentable_time_falls_back_to_the_unix_number() {
        assert_eq!(
            format_local_time(u64::MAX),
            format!("unix time {}", u64::MAX)
        );
    }

    #[test]
    fn warnings_put_store_warnings_before_uses() {
        let mut report = FallbackReport {
            uses: vec![used()],
            store_warnings: Vec::new(),
        };
        report.warn_store("could not save secret fallback values: boom");
        let lines = report.warnings();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("could not save"), "{lines:?}");
        assert!(lines[1].contains("TOKEN"), "{lines:?}");
        assert!(lines.iter().all(|line| line.starts_with("Warning: ")));
    }

    #[test]
    fn a_use_line_names_key_provider_and_reason_and_nothing_secret() {
        let line = used().warning();
        assert!(line.contains("`TOKEN`"), "{line}");
        assert!(line.contains("`op`"), "{line}");
        assert!(line.contains("op is not signed in"), "{line}");
        assert!(line.contains(&format_local_time(1_782_000_000)), "{line}");
    }
}
