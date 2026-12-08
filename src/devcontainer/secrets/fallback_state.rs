//! A host record of which secrets the last `dev up` took from the fallback,
//! so `dev status` can show it after the warnings have scrolled away. It holds
//! names, providers and times, never a value or a reference.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::util::paths::DevHome;

/// The resolve time a record came from. A reused container keeps its `create`
/// values until `dev up --rebuild`, so the two need different advice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordedTime {
    Create,
    Up,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FallbackRecord {
    pub key: String,
    pub provider: String,
    pub saved_at: u64,
    pub resolve: RecordedTime,
}

/// Which records a `dev up` replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordScope {
    /// Resolved `create` and `up` entries: replaces every record.
    Creating,
    /// Resolved only `up` entries: the `create` records still describe the
    /// container's environment, so they stay.
    Reusing,
}

#[derive(Serialize, Deserialize)]
struct StateFile {
    keys: Vec<FallbackRecord>,
}

/// A missing file is no records; an unreadable or unparsable one is an error
/// naming the path.
pub fn read_fallback_state_in(home: &DevHome, hash: &str) -> Result<Vec<FallbackRecord>, String> {
    let path = home.secret_fallback_state_file(hash);
    read_state_at(&path).map_err(|error| format!("{}: {error}", path.display()))
}

fn read_state_at(path: &Path) -> Result<Vec<FallbackRecord>, String> {
    match std::fs::read_to_string(path) {
        Ok(body) => serde_json::from_str::<StateFile>(&body)
            .map(|file| file.keys)
            .map_err(|error| error.to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error.to_string()),
    }
}

/// No lock: two `dev up`s of one workspace already race on the container, and
/// the write is atomic.
pub fn record_fallback_uses_in(
    home: &DevHome,
    hash: &str,
    scope: RecordScope,
    uses: Vec<FallbackRecord>,
) -> std::io::Result<()> {
    let path = home.secret_fallback_state_file(hash);
    let mut records = match scope {
        RecordScope::Creating => Vec::new(),
        RecordScope::Reusing => kept_create_records(&path),
    };
    records.extend(uses);
    records.sort_by(|a, b| a.key.cmp(&b.key));
    if records.is_empty() {
        return crate::util::fs::remove_if_present(&path).map_err(std::io::Error::other);
    }
    let body =
        serde_json::to_string(&StateFile { keys: records }).map_err(std::io::Error::other)?;
    crate::util::fs::write_private_file(&path, body.as_bytes())
}

fn kept_create_records(path: &Path) -> Vec<FallbackRecord> {
    read_state_at(path)
        .unwrap_or_default()
        .into_iter()
        .filter(|record| record.resolve == RecordedTime::Create)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const HASH: &str = "0123456789abcdef";

    fn record(key: &str, resolve: RecordedTime) -> FallbackRecord {
        FallbackRecord {
            key: key.to_string(),
            provider: "op".to_string(),
            saved_at: 1_782_000_000,
            resolve,
        }
    }

    fn keys(home: &DevHome) -> Vec<String> {
        read_fallback_state_in(home, HASH)
            .unwrap()
            .into_iter()
            .map(|r| r.key)
            .collect()
    }

    fn seed(home: &DevHome, records: Vec<FallbackRecord>) {
        record_fallback_uses_in(home, HASH, RecordScope::Creating, records).unwrap();
    }

    #[test]
    fn a_creating_up_replaces_every_record() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(
            &home,
            vec![
                record("A", RecordedTime::Create),
                record("B", RecordedTime::Up),
            ],
        );

        let fresh = vec![record("C", RecordedTime::Create)];
        record_fallback_uses_in(&home, HASH, RecordScope::Creating, fresh).unwrap();

        assert_eq!(keys(&home), ["C"]);
    }

    #[test]
    fn a_reusing_up_keeps_create_records_and_replaces_up_records() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(
            &home,
            vec![
                record("A", RecordedTime::Create),
                record("B", RecordedTime::Up),
            ],
        );

        let fresh = vec![record("C", RecordedTime::Up)];
        record_fallback_uses_in(&home, HASH, RecordScope::Reusing, fresh).unwrap();

        assert_eq!(keys(&home), ["A", "C"]);
    }

    #[test]
    fn no_records_left_removes_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home, vec![record("B", RecordedTime::Up)]);
        let path = home.secret_fallback_state_file(HASH);
        assert!(path.exists());

        record_fallback_uses_in(&home, HASH, RecordScope::Reusing, vec![]).unwrap();

        assert!(!path.exists());
    }

    #[test]
    fn the_record_is_owner_only_and_holds_no_value() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home, vec![record("A", RecordedTime::Create)]);
        let path = home.secret_fallback_state_file(HASH);

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let entry = raw["keys"][0].as_object().unwrap();
        let mut names: Vec<_> = entry.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["key", "provider", "resolve", "savedAt"]);
    }

    #[test]
    fn a_missing_file_reads_as_no_records_and_a_corrupt_one_as_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        assert_eq!(read_fallback_state_in(&home, HASH), Ok(vec![]));

        let path = home.secret_fallback_state_file(HASH);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{not json").unwrap();

        let error = read_fallback_state_in(&home, HASH).unwrap_err();
        assert!(error.contains(&path.display().to_string()), "{error}");
    }
}
