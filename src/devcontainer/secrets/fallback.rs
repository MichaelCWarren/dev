//! The last good value of each secret, kept in a keychain file `dev` owns.
//!
//! A later task falls back to it when a provider such as `op` fails. The store
//! is a keychain FILE, `~/.dev/secrets/fallback.keychain-db`, and never the
//! login keychain: the login keychain prompts a human, and `dev` runs
//! unattended. Nothing here touches it, and the file is never added to the
//! keychain search list.
//!
//! Security note: the file's password sits in a 0600 file beside it, so the
//! protection is that of a 0600 file. Any process running as the user can read
//! both. What the keychain adds is that values are encrypted at rest.
//!
//! Probed live against `/usr/bin/security -i` on macOS 27.0 on 2026-12-07, on
//! a scratch keychain file:
//!
//! - A successful create or add writes nothing to stdout or stderr and exits 0.
//! - `-i` honors double quotes around a path holding a space.
//! - `-i` reads lines of at most 4096 bytes. A longer `add-generic-password`
//!   line is cut, the rest runs as a second (bogus) command, and the add fails
//!   with -60008. So for a value whose line would not fit, `save` writes a
//!   superseded marker instead, clearing the older copy.
//! - Every `find-generic-password -g` that finds an item writes its attributes
//!   to stdout, in blocks starting `keychain: `, and a `password: ` line to
//!   stderr. One that misses writes `find-generic-password: returned -25300` to
//!   stderr and nothing to stdout.
//! - `-w ""` with a quoted keychain path after it stores an empty password in
//!   that keychain: `""` stays an empty argument and does not eat the path.
//!   `find-generic-password -g` then writes exactly `password: ` and a newline.
//! - `add-generic-password -U ... -j superseded -w ""` over an existing item
//!   replaces both its comment and its password.
//! - `delete-generic-password` is unusable here: deleting an item dumps its
//!   attributes on stdout and `password has been deleted.` on stderr, and
//!   deleting a missing one writes `returned -25300` to stderr. Either trips
//!   the save's silent-run check.
//! - A wrong password writes `unlock-keychain: returned -25293` to stderr. The
//!   exit status is the last command's, so it cannot tell. A keychain that is
//!   still unlocked from an earlier process reads fine regardless.
//! - Reading a locked keychain makes each find fail with -60008.

#[cfg(test)]
mod fake;
#[cfg(any(target_os = "macos", test))]
mod keychain_file;
#[cfg(any(target_os = "macos", test))]
mod permissions;

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;

use sha2::{Digest, Sha256};

use super::SecretValue;
use super::reference::SecretRef;
use crate::util::paths::DevHome;

#[cfg(test)]
pub(crate) use fake::FakeFallbackStore;
#[cfg(target_os = "macos")]
pub(crate) use keychain_file::KeychainFileStore;

/// The sha256 hex of a secret's provider, reference and options: 64 lowercase
/// hex characters, and the account its item is stored under.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub(crate) struct FallbackKey(String);

impl FallbackKey {
    // Only the macOS keychain store reads the key back.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A saved value and the unix second it was saved at.
#[derive(Debug, Clone)]
pub(crate) struct SavedSecret {
    pub(crate) value: SecretValue,
    pub(crate) saved_at: u64,
}

/// What a `load` found. A key asked for and absent from `found` has nothing
/// usable saved. `notes` are full-sentence warnings without the `Warning: `
/// prefix.
#[derive(Debug, Default)]
pub(crate) struct Loaded {
    pub(crate) found: BTreeMap<FallbackKey, SavedSecret>,
    pub(crate) notes: Vec<String>,
}

/// What a `save` has to say; `notes` as in [`Loaded`]. `too_long` holds the
/// keys whose values did not fit, left for the caller to name, because the
/// store never learns which variable a key belongs to.
#[derive(Debug, Default)]
pub(crate) struct SaveOutcome {
    pub(crate) notes: Vec<String>,
    pub(crate) too_long: Vec<FallbackKey>,
}

/// Every message here is safe to print: none carries a value, the keychain
/// password, or any byte of what `security` wrote.
// Only the macOS keychain store builds these; elsewhere there is no store.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, thiserror::Error)]
pub(crate) enum FallbackError {
    #[error("The secret fallback store at {} is unavailable: {reason}", .path.display())]
    Unavailable { path: PathBuf, reason: String },

    #[error("The secret fallback store could not use {}: {source}", .path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("Timed out waiting for the secret fallback lock at {}", .path.display())]
    LockTimeout { path: PathBuf },

    #[error("`security` did not finish within 10 s")]
    TimedOut,

    #[error("Could not start `security`: {0}")]
    Spawn(std::io::Error),

    #[error("`security` could not {action} the fallback: {detail}")]
    Security {
        action: &'static str,
        detail: String,
    },
}

pub(crate) type FallbackFut<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, FallbackError>> + Send + 'a>>;

/// Batch storage for fallback values. A failure is a warning for the caller,
/// never a failed command.
pub(crate) trait FallbackStore: Send + Sync {
    fn save<'a>(
        &'a self,
        entries: &'a [(FallbackKey, SecretValue)],
        saved_at: u64,
    ) -> FallbackFut<'a, SaveOutcome>;

    fn load<'a>(&'a self, keys: &'a [FallbackKey]) -> FallbackFut<'a, Loaded>;
}

/// The keychain-file store on macOS. Elsewhere there is none, so nothing is
/// saved and a failed provider fails as it always did.
pub(crate) fn fallback_store_in(home: &DevHome) -> Option<Box<dyn FallbackStore>> {
    #[cfg(target_os = "macos")]
    {
        Some(Box::new(KeychainFileStore::new(
            home.clone(),
            Box::new(keychain_file::SecurityCommand),
            unsafe { libc::getuid() },
        )))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = home;
        None
    }
}

const KEY_VERSION: &str = "dev-secret-fallback/v1";

/// The item account for `secret`. The environment variable name, `optional`
/// and `resolve_time` are not inputs: the same secret under another name is
/// the same item. Each field is length-prefixed so field boundaries cannot
/// move.
pub(crate) fn fallback_key(secret: &SecretRef) -> FallbackKey {
    let mut hasher = Sha256::new();
    push_field(&mut hasher, KEY_VERSION);
    push_field(&mut hasher, secret.provider());
    push_field(&mut hasher, secret.reference());
    for (name, value) in secret.options() {
        push_field(&mut hasher, name);
        let mut canonical = String::new();
        write_canonical(value, &mut canonical);
        push_field(&mut hasher, &canonical);
    }
    FallbackKey(hex::encode(hasher.finalize()))
}

fn push_field(hasher: &mut Sha256, field: &str) {
    hasher.update((field.len() as u64).to_be_bytes());
    hasher.update(field.as_bytes());
}

/// JSON with object keys sorted at every depth. `serde_json` keeps nested
/// objects in file order, so the same options written in another order would
/// otherwise be another key.
fn write_canonical(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Object(map) => {
            let mut names: Vec<&String> = map.keys().collect();
            names.sort();
            out.push('{');
            for (index, name) in names.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String(name.clone()).to_string());
                out.push(':');
                if let Some(child) = map.get(name) {
                    write_canonical(child, out);
                }
            }
            out.push('}');
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devcontainer::secrets::reference::ResolveTime;

    fn base() -> SecretRef {
        SecretRef::new("A", "op", "Private/Item/field")
            .unwrap()
            .with_option("account", serde_json::json!("my"))
    }

    fn json(text: &str) -> serde_json::Value {
        serde_json::from_str(text).unwrap()
    }

    #[test]
    fn key_is_stable() {
        assert_eq!(
            fallback_key(&base()).as_str(),
            "8f2fc648b8f6267aa90acd2ff358129d0725b3511fa923d0ef3c84893a746e06",
            "the encoding changed shape: bump KEY_VERSION and the golden together"
        );
    }

    #[test]
    fn key_is_64_lowercase_hex() {
        let key = fallback_key(&base());
        assert_eq!(key.as_str().len(), 64);
        assert!(
            key.as_str()
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }

    #[test]
    fn key_ignores_env_name_optional_and_resolve_time() {
        let other = SecretRef::new("B", "op", "Private/Item/field")
            .unwrap()
            .with_option("account", serde_json::json!("my"))
            .with_optional(true)
            .with_resolve_time(ResolveTime::Exec);
        assert_eq!(fallback_key(&base()), fallback_key(&other));
    }

    #[test]
    fn key_changes_with_provider_ref_and_each_option() {
        let original = fallback_key(&base());
        let provider = SecretRef::new("A", "keychain", "Private/Item/field")
            .unwrap()
            .with_option("account", serde_json::json!("my"));
        let reference = SecretRef::new("A", "op", "Private/Item/other")
            .unwrap()
            .with_option("account", serde_json::json!("my"));
        let value = base().with_option("account", serde_json::json!("your"));
        let extra = base().with_option("vault", serde_json::json!("v"));
        let missing = SecretRef::new("A", "op", "Private/Item/field").unwrap();
        for changed in [provider, reference, value, extra, missing] {
            assert_ne!(original, fallback_key(&changed));
        }
    }

    #[test]
    fn key_length_prefix_prevents_concatenation_collisions() {
        let first = SecretRef::new("A", "op", "ab").unwrap();
        let second = SecretRef::new("A", "opa", "b").unwrap();
        assert_ne!(fallback_key(&first), fallback_key(&second));
    }

    #[test]
    fn key_is_independent_of_nested_object_order() {
        let one = base().with_option("x", json(r#"{"a":1,"b":2}"#));
        let two = base().with_option("x", json(r#"{"b":2,"a":1}"#));
        assert_eq!(fallback_key(&one), fallback_key(&two));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn there_is_no_fallback_store_off_macos() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(fallback_store_in(&DevHome::at(tmp.path())).is_none());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }
}
