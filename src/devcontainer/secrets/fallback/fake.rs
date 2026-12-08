//! An in-memory [`FallbackStore`] for tests of the code that calls the real one.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use super::{
    FallbackError, FallbackFut, FallbackKey, FallbackStore, Loaded, SaveOutcome, SavedSecret,
};
use crate::devcontainer::secrets::SecretValue;

/// Clones share state, so a test keeps one while the registry owns another.
#[derive(Clone)]
pub(crate) struct FakeFallbackStore {
    state: Arc<Mutex<FakeState>>,
}

#[derive(Default)]
struct FakeState {
    saved: BTreeMap<FallbackKey, SavedSecret>,
    save_failure: Option<String>,
    load_failure: Option<String>,
    max_value_len: Option<usize>,
    save_calls: usize,
    load_calls: usize,
}

impl FakeFallbackStore {
    pub(crate) fn new() -> Self {
        FakeFallbackStore {
            state: Default::default(),
        }
    }

    pub(crate) fn with_saved(self, key: FallbackKey, value: &str, saved_at: u64) -> Self {
        self.state.lock().unwrap().saved.insert(
            key,
            SavedSecret {
                value: SecretValue::new(value),
                saved_at,
            },
        );
        self
    }

    pub(crate) fn failing_save(self, reason: &str) -> Self {
        self.state.lock().unwrap().save_failure = Some(reason.to_string());
        self
    }

    pub(crate) fn failing_load(self, reason: &str) -> Self {
        self.state.lock().unwrap().load_failure = Some(reason.to_string());
        self
    }

    /// Values longer than `len` bytes are not saved, clear the key's older
    /// copy and come back in `too_long`, the way the keychain store treats a
    /// line that won't fit.
    /// This caps the raw value; the keychain store caps the whole line, where
    /// hex encoding doubles the value.
    pub(crate) fn with_max_value_len(self, len: usize) -> Self {
        self.state.lock().unwrap().max_value_len = Some(len);
        self
    }

    pub(crate) fn failing(reason: &str) -> Self {
        FakeFallbackStore::new()
            .failing_save(reason)
            .failing_load(reason)
    }

    pub(crate) fn saved(&self) -> BTreeMap<FallbackKey, SavedSecret> {
        self.state.lock().unwrap().saved.clone()
    }

    pub(crate) fn save_calls(&self) -> usize {
        self.state.lock().unwrap().save_calls
    }

    pub(crate) fn load_calls(&self) -> usize {
        self.state.lock().unwrap().load_calls
    }
}

fn fake_unavailable(reason: &str) -> FallbackError {
    FallbackError::Unavailable {
        path: PathBuf::from("fake"),
        reason: reason.to_string(),
    }
}

impl FallbackStore for FakeFallbackStore {
    // The lock is taken and released here, so no guard enters the future and
    // the future stays `Send`.
    fn save<'a>(
        &'a self,
        entries: &'a [(FallbackKey, SecretValue)],
        saved_at: u64,
    ) -> FallbackFut<'a, SaveOutcome> {
        let mut state = self.state.lock().unwrap();
        state.save_calls += 1;
        let answer = match state.save_failure.clone() {
            Some(reason) => Err(fake_unavailable(&reason)),
            None => {
                let max = state.max_value_len.unwrap_or(usize::MAX);
                let mut outcome = SaveOutcome::default();
                for (key, value) in entries {
                    if value.expose().len() > max {
                        outcome.too_long.push(key.clone());
                        state.saved.remove(key);
                        continue;
                    }
                    let saved = SavedSecret {
                        value: value.clone(),
                        saved_at,
                    };
                    state.saved.insert(key.clone(), saved);
                }
                Ok(outcome)
            }
        };
        Box::pin(async move { answer })
    }

    fn load<'a>(&'a self, keys: &'a [FallbackKey]) -> FallbackFut<'a, Loaded> {
        let mut state = self.state.lock().unwrap();
        state.load_calls += 1;
        let answer = match state.load_failure.clone() {
            Some(reason) => Err(fake_unavailable(&reason)),
            None => {
                let found = keys
                    .iter()
                    .filter_map(|key| state.saved.get(key).map(|item| (key.clone(), item.clone())))
                    .collect();
                Ok(Loaded {
                    found,
                    notes: Vec::new(),
                })
            }
        };
        Box::pin(async move { answer })
    }
}

mod tests {
    use super::*;
    use crate::devcontainer::secrets::fallback::fallback_key;
    use crate::devcontainer::secrets::reference::SecretRef;

    fn op_ref() -> SecretRef {
        SecretRef::new("A", "op", "Private/Item/field").unwrap()
    }

    #[tokio::test]
    async fn fake_store_round_trips_and_fails_on_request() {
        let key = fallback_key(&op_ref());
        let other = fallback_key(&op_ref().with_option("x", serde_json::json!(1)));
        let fake = FakeFallbackStore::new().with_saved(other.clone(), "old", 5);

        fake.save(&[(key.clone(), SecretValue::new("new"))], 9)
            .await
            .unwrap();
        fake.save(&[(key.clone(), SecretValue::new("newer"))], 10)
            .await
            .unwrap();
        let loaded = fake.load(std::slice::from_ref(&key)).await.unwrap();

        assert_eq!(loaded.found.len(), 1);
        assert_eq!(loaded.found[&key].value.expose(), "newer");
        assert_eq!(loaded.found[&key].saved_at, 10);
        assert_eq!(fake.saved().len(), 2);
        assert_eq!((fake.save_calls(), fake.load_calls()), (2, 1));

        let failing = FakeFallbackStore::failing("nope");
        let error = failing.load(std::slice::from_ref(&key)).await.unwrap_err();
        assert!(matches!(error, FallbackError::Unavailable { ref reason, .. } if reason == "nope"));
        assert!(failing.save(&[], 1).await.is_err());
    }

    #[tokio::test]
    async fn fake_store_clears_the_saved_copy_of_a_value_too_long_to_save() {
        let key = fallback_key(&op_ref());
        let fake = FakeFallbackStore::new()
            .with_saved(key.clone(), "old", 1)
            .with_max_value_len(4);

        let outcome = fake
            .save(&[(key.clone(), SecretValue::new("too-long"))], 2)
            .await
            .unwrap();

        assert_eq!(outcome.too_long, std::slice::from_ref(&key));
        let loaded = fake.load(std::slice::from_ref(&key)).await.unwrap();
        assert!(loaded.found.is_empty());
    }
}
