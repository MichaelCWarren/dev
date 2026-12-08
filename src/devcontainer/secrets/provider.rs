//! The seam every secret provider implements: the [`SecretProvider`] trait, the
//! [`ProviderRegistry`] that maps a provider name to an implementation, and the
//! three-way lookup that ends in a built-in, a `dev-secret-<name>` plugin on the
//! search path, or the error early validation reports.
//!
//! `resolve` is batch by design: it is what lets `op` collapse eight lookups
//! into one `op inject`, and therefore one biometric prompt. Exec-time
//! re-resolution is the same call with a different slice of refs, not a second
//! entry point.
//!
//! Two rules live here rather than in any provider. The registry applies
//! `optional`, so no provider reads that flag and no provider drops a key it was
//! handed. And the registry owns the filesystem, so the plugin lookup re-checks
//! a provider name before joining it to a directory even though the reference
//! parser already restricted the charset.
//!
//! Providers never cache. The registry alone saves `op` values after a good
//! resolve and serves them only when `op` fails the whole batch, so a stale
//! value is never preferred over a live answer.

use super::SecretValue;
use super::fallback::{FallbackKey, FallbackStore, Loaded, SavedSecret, fallback_key};
use super::fallback_use::{FallbackReport, FallbackUse, Resolution};
use super::reference::SecretRef;
use crate::devcontainer::secrets::providers::plugin::PluginProvider;
use crate::devcontainer::secrets::providers::{
    EnvProvider, ExecProvider, FileProvider, KeychainProvider, OpProvider,
};
use crate::error::DevError;
use crate::runtime::BoxFut;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(test)]
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Reason attached to a key the provider answered nothing about at all.
const NO_VALUE_RETURNED: &str = "the provider returned no value for this key";

/// Resolves the secrets belonging to one provider.
///
/// Batch by design: it is what lets `op` collapse eight lookups into a single
/// `op inject` and therefore a single biometric prompt.
// The allow comes off when Group 5's `up.rs` validation reaches these types.
#[allow(dead_code)]
pub trait SecretProvider: Send + Sync {
    /// The scheme this provider answers to (`op`, `keychain`, `env`, ...).
    ///
    /// `&str` rather than `&'static str`: a plugin provider learns its name at
    /// runtime and would otherwise need a `Box::leak` per plugin.
    fn name(&self) -> &str;

    /// Resolve every ref in one call.
    ///
    /// `Err` means the whole batch failed and no key in it could have resolved;
    /// a single key that failed while the rest succeeded belongs in
    /// [`ResolvedBatch::push_failure`]. Implementations must not cache (the registry owns the fallback) and must
    /// not read [`SecretRef::optional`].
    ///
    /// The shared `'a` on `&self` and `refs` lets a provider borrow the slice it
    /// was handed instead of cloning it into the future.
    fn resolve<'a>(&'a self, refs: &'a [SecretRef]) -> BoxFut<'a, ResolvedBatch>;

    /// Whether the registry saves this provider's values and serves them when
    /// the provider fails a whole batch.
    fn supports_fallback(&self) -> bool {
        false
    }
}

/// One key a provider could not resolve while the rest of the batch succeeded.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct KeyFailure {
    pub key: String,
    /// Why it failed. May name the reference or a path, never a value, and never
    /// the key: [`reconcile`] wraps this in `SecretResolution { key, .. }`, so a
    /// reason that repeats the key stutters in the rendered message.
    pub reason: String,
}

/// What one provider returned for one batch of refs.
///
/// `Debug` is derived and stays safe because `SecretValue`'s own `Debug` prints
/// `***`.
#[derive(Debug, Default)]
#[allow(dead_code)]
pub struct ResolvedBatch {
    values: Vec<(String, SecretValue)>,
    failures: Vec<KeyFailure>,
}

#[allow(dead_code)]
impl ResolvedBatch {
    pub fn new() -> Self {
        ResolvedBatch::default()
    }

    pub fn push_value(&mut self, key: impl Into<String>, value: SecretValue) {
        self.values.push((key.into(), value));
    }

    pub fn push_failure(&mut self, key: impl Into<String>, reason: impl Into<String>) {
        self.failures.push(KeyFailure {
            key: key.into(),
            reason: reason.into(),
        });
    }

    pub fn values(&self) -> &[(String, SecretValue)] {
        &self.values
    }

    pub fn failures(&self) -> &[KeyFailure] {
        &self.failures
    }

    pub fn into_parts(self) -> (Vec<(String, SecretValue)>, Vec<KeyFailure>) {
        (self.values, self.failures)
    }
}

/// The directories a `dev-secret-<name>` lookup searches.
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct PluginPath {
    entries: Vec<PathBuf>,
}

#[allow(dead_code)]
impl PluginPath {
    /// The process `PATH`.
    pub fn from_env() -> Self {
        PluginPath::from_os_str(&std::env::var_os("PATH").unwrap_or_default())
    }

    /// A search path from a `PATH`-shaped value. Taking the value as data is
    /// what makes the plugin fallback testable without mutating the process
    /// environment, which edition 2024 makes `unsafe` and which would race every
    /// other test in this process.
    pub fn from_os_str(value: &OsStr) -> Self {
        PluginPath {
            entries: std::env::split_paths(value)
                // POSIX reads an empty entry as the current directory, which
                // would pick a plugin up out of the workspace by accident.
                .filter(|entry| !entry.as_os_str().is_empty())
                .collect(),
        }
    }

    /// The first executable file named `binary` in the search path.
    pub fn find(&self, binary: &str) -> Option<PathBuf> {
        if !is_single_path_component(binary) {
            return None;
        }
        self.entries
            .iter()
            .map(|dir| dir.join(binary))
            .find(|candidate| is_executable_file(candidate))
    }
}

/// A `dev-secret-<provider>` executable found on the search path.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct PluginBinary {
    pub provider: String,
    pub path: PathBuf,
}

/// What a provider name resolved to.
#[allow(dead_code)]
pub enum ProviderLookup<'a> {
    BuiltIn(&'a dyn SecretProvider),
    Plugin(PluginBinary),
}

/// Hand-written because `&dyn SecretProvider` is not `Debug`. Prints the
/// provider name and the plugin path, both of which are already public.
impl std::fmt::Debug for ProviderLookup<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProviderLookup::BuiltIn(provider) => {
                f.debug_tuple("BuiltIn").field(&provider.name()).finish()
            }
            ProviderLookup::Plugin(binary) => f.debug_tuple("Plugin").field(binary).finish(),
        }
    }
}

/// The providers one command can resolve secrets through.
///
/// Holds the workspace folder and the plugin search path because both are fixed
/// for one command: callers build the registry once and then ask it questions.
#[allow(dead_code)]
pub struct ProviderRegistry {
    providers: BTreeMap<String, Box<dyn SecretProvider>>,
    workspace: PathBuf,
    plugin_path: PluginPath,
    fallback: Option<Box<dyn FallbackStore>>,
}

#[allow(dead_code)]
impl ProviderRegistry {
    /// The registry production uses: built-ins registered, plugins found on the
    /// process `PATH`. Empty of built-ins until Group 4 and Group 5 register
    /// `env`, `file`, `op`, `keychain` and `exec` here.
    pub fn with_builtins(workspace: &Path, op_timeout: Duration) -> Self {
        ProviderRegistry::builtins(workspace, PluginPath::from_env(), op_timeout)
    }

    /// [`Self::with_builtins`] with an explicit plugin search path, so tests
    /// point the fallback at a `TempDir`.
    pub fn with_builtins_in(workspace: &Path, plugin_path: PluginPath) -> Self {
        ProviderRegistry::builtins(workspace, plugin_path, super::DEFAULT_OP_TIMEOUT)
    }

    fn builtins(workspace: &Path, plugin_path: PluginPath, op_timeout: Duration) -> Self {
        let mut registry = ProviderRegistry::empty(workspace, plugin_path);
        registry.register(Box::new(EnvProvider));
        registry.register(Box::new(ExecProvider::new(workspace)));
        registry.register(Box::new(FileProvider::new(workspace)));
        registry.register(Box::new(KeychainProvider));
        registry.register(Box::new(OpProvider::new(op_timeout)));
        registry
    }

    /// No providers. Tests register their own.
    pub fn empty(workspace: &Path, plugin_path: PluginPath) -> Self {
        ProviderRegistry {
            providers: BTreeMap::new(),
            workspace: workspace.to_path_buf(),
            plugin_path,
            fallback: None,
        }
    }

    /// Attach the fallback store. `secrets.fallback: false` is applied by not
    /// calling this.
    pub(crate) fn with_fallback(mut self, store: Box<dyn FallbackStore>) -> Self {
        self.fallback = Some(store);
        self
    }

    /// Store a provider under its own `name()`. Re-registering a name replaces it.
    pub fn register(&mut self, provider: Box<dyn SecretProvider>) {
        self.providers.insert(provider.name().to_string(), provider);
    }

    /// Registered names, sorted by the `BTreeMap`, so error text is identical
    /// run to run.
    pub fn known_names(&self) -> Vec<&str> {
        self.providers.keys().map(String::as_str).collect()
    }

    /// The workspace folder, for providers that resolve relative paths.
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// A registered name, else a `dev-secret-<provider>` on the registry's
    /// plugin search path, else an error naming the key and the provider.
    pub fn lookup(&self, key: &str, provider: &str) -> Result<ProviderLookup<'_>, DevError> {
        if let Some(built_in) = self.providers.get(provider) {
            return Ok(ProviderLookup::BuiltIn(built_in.as_ref()));
        }
        if let Some(path) = self.plugin_binary(provider) {
            return Ok(ProviderLookup::Plugin(PluginBinary {
                provider: provider.to_string(),
                path,
            }));
        }
        Err(unknown_provider_error(key, provider, &self.known_names()))
    }

    /// Resolve every ref, one provider call per distinct provider. Pairs come
    /// back in `refs` order, not grouped by provider.
    ///
    /// `secrets.json` loading rejects duplicate keys, so nothing here
    /// deduplicates; two refs sharing a key both resolve and the caller's map
    /// insert decides.
    pub async fn resolve_all(&self, refs: &[SecretRef]) -> Result<Resolution, DevError> {
        let mut resolved: BTreeMap<String, SecretValue> = BTreeMap::new();
        let mut report = FallbackReport::default();
        for (provider, group) in group_by_provider(refs) {
            // The lookup sits outside the whole-batch failure path on purpose: a
            // provider name nothing answers to is a config error that fails the
            // command, and `optional` cannot excuse it. That keeps resolution in
            // step with early validation, which reports the same error.
            let first_key = group.first().map(SecretRef::key).unwrap_or_default();
            let (batch, supports_fallback) = match self.lookup(first_key, &provider)? {
                ProviderLookup::BuiltIn(built_in) => {
                    (built_in.resolve(&group).await, built_in.supports_fallback())
                }
                ProviderLookup::Plugin(binary) => {
                    let plugin = PluginProvider::new(binary, self.workspace());
                    (plugin.resolve(&group).await, plugin.supports_fallback())
                }
            };
            let cached = self.cacheable(&group, supports_fallback);
            let batch = match batch {
                Ok(batch) => {
                    save_resolved(cached, &batch, &mut report).await;
                    batch
                }
                Err(err) => fall_back(&group, cached, whole_batch_reason(err), &mut report).await,
            };
            resolved.extend(reconcile(&group, batch)?);
        }
        let values = refs
            .iter()
            .filter_map(|r| {
                resolved
                    .get(r.key())
                    .map(|value| (r.key().to_string(), value.clone()))
            })
            .collect();
        Ok(Resolution { values, report })
    }

    /// The store and the refs of `group` it covers, or `None` when it covers
    /// none, so a group with nothing cacheable never calls the store.
    fn cacheable<'a>(
        &'a self,
        group: &'a [SecretRef],
        supports_fallback: bool,
    ) -> Option<Cached<'a>> {
        if !supports_fallback {
            return None;
        }
        let store = self.fallback.as_deref()?;
        let entries: Vec<(&SecretRef, FallbackKey)> = group
            .iter()
            .filter(|r| r.cache())
            .map(|r| (r, fallback_key(r)))
            .collect();
        (!entries.is_empty()).then_some(Cached { store, entries })
    }

    /// The plugin executable for a provider name, or `None` when the name is not
    /// a single path component. Guarding here is what stops a provider name from
    /// building a path of its own: `dev-secret-../../../tmp/evil` would
    /// otherwise walk out of the search directory.
    fn plugin_binary(&self, provider: &str) -> Option<PathBuf> {
        if !is_single_path_component(provider) {
            return None;
        }
        self.plugin_path.find(&format!("dev-secret-{provider}"))
    }
}

/// The fallback store and the refs of one group it covers, each with the key
/// its item is stored under.
struct Cached<'a> {
    store: &'a dyn FallbackStore,
    entries: Vec<(&'a SecretRef, FallbackKey)>,
}

impl Cached<'_> {
    fn saved<'l>(&self, secret: &SecretRef, loaded: &'l Loaded) -> Option<&'l SavedSecret> {
        let (_, key) = self
            .entries
            .iter()
            .find(|(r, _)| std::ptr::eq(*r, secret))?;
        loaded.found.get(key)
    }
}

/// Save what a good resolve returned. A store problem is a warning only.
async fn save_resolved(
    cached: Option<Cached<'_>>,
    batch: &ResolvedBatch,
    report: &mut FallbackReport,
) {
    let Some(cached) = cached else {
        return;
    };
    // Walks the asked-for refs, not the batch, so a value the provider
    // returned unasked is never saved.
    let entries: Vec<(&SecretRef, FallbackKey, SecretValue)> = cached
        .entries
        .into_iter()
        .filter_map(|(r, key)| {
            let (_, value) = batch.values().iter().find(|(name, _)| name == r.key())?;
            Some((r, key, value.clone()))
        })
        .collect();
    if entries.is_empty() {
        return;
    }
    let to_save: Vec<(FallbackKey, SecretValue)> = entries
        .iter()
        .map(|(_, key, value)| (key.clone(), value.clone()))
        .collect();
    match cached.store.save(&to_save, unix_now()).await {
        Ok(outcome) => {
            outcome
                .notes
                .iter()
                .for_each(|note| report.warn_store(note));
            for (r, _, value) in entries
                .iter()
                .filter(|(_, key, _)| outcome.too_long.contains(key))
            {
                report.warn_store(too_long_warning(r.key(), value));
            }
        }
        Err(err) => report.warn_store(format!("could not save secret fallback values: {err}")),
    }
}

/// Names the variable and the size only, never the value or the reference.
fn too_long_warning(key: &str, value: &SecretValue) -> String {
    format!(
        "secret `{key}` is too long for the fallback store ({} bytes), so it was not saved",
        value.expose().len()
    )
}

/// The batch to reconcile after a provider failed whole: saved values where
/// there are any, the provider's reason for every other key.
async fn fall_back(
    group: &[SecretRef],
    cached: Option<Cached<'_>>,
    reason: String,
    report: &mut FallbackReport,
) -> ResolvedBatch {
    let Some(cached) = cached else {
        return batch_failure(group, reason);
    };
    let keys: Vec<FallbackKey> = cached.entries.iter().map(|(_, key)| key.clone()).collect();
    let loaded = match cached.store.load(&keys).await {
        Ok(loaded) => loaded,
        Err(err) => {
            report.warn_store(format!(
                "could not read saved secret fallback values: {err}"
            ));
            return batch_failure(group, reason);
        }
    };
    loaded.notes.iter().for_each(|note| report.warn_store(note));
    let mut batch = ResolvedBatch::new();
    for r in group {
        match cached.saved(r, &loaded) {
            Some(saved) => {
                batch.push_value(r.key(), saved.value.clone());
                report.uses.push(FallbackUse {
                    key: r.key().to_string(),
                    provider: r.provider().to_string(),
                    saved_at: saved.saved_at,
                    reason: reason.clone(),
                });
            }
            None => batch.push_failure(r.key(), reason.clone()),
        }
    }
    batch
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Group refs by provider, keeping first-appearance order of providers and
/// declaration order within each group. Pure, no I/O.
fn group_by_provider(refs: &[SecretRef]) -> Vec<(String, Vec<SecretRef>)> {
    let mut groups: Vec<(String, Vec<SecretRef>)> = Vec::new();
    for r in refs {
        match groups.iter_mut().find(|(name, _)| name == r.provider()) {
            Some((_, group)) => group.push(r.clone()),
            None => groups.push((r.provider().to_string(), vec![r.clone()])),
        }
    }
    groups
}

/// Turn one provider's batch into pairs, applying `optional` per key.
///
/// A key the provider mentioned in neither list counts as a failure: a provider
/// bug must not silently drop a required secret. A key the provider returned
/// that nobody asked for is ignored, which matters most for the plugin tier
/// where the response is JSON written by someone else's binary.
fn reconcile(
    refs: &[SecretRef],
    batch: ResolvedBatch,
) -> Result<Vec<(String, SecretValue)>, DevError> {
    let (values, failures) = batch.into_parts();
    let values: BTreeMap<String, SecretValue> = values.into_iter().collect();
    let failures: BTreeMap<String, String> = failures
        .into_iter()
        .map(|failure| (failure.key, failure.reason))
        .collect();

    let mut pairs = Vec::new();
    for r in refs {
        if let Some(value) = values.get(r.key()) {
            pairs.push((r.key().to_string(), value.clone()));
            continue;
        }
        if r.optional() {
            continue;
        }
        return Err(DevError::SecretResolution {
            key: r.key().to_string(),
            provider: r.provider().to_string(),
            reason: failures
                .get(r.key())
                .cloned()
                .unwrap_or_else(|| NO_VALUE_RETURNED.to_string()),
        });
    }
    Ok(pairs)
}

/// Spread a whole-batch failure across every key in the group, so `optional`
/// means the same thing whichever way a provider failed.
pub(crate) fn batch_failure(refs: &[SecretRef], reason: String) -> ResolvedBatch {
    let mut batch = ResolvedBatch::new();
    for r in refs {
        batch.push_failure(r.key(), reason.clone());
    }
    batch
}

/// The reason a whole-batch failure carries into each key. `SecretProviderFailed`
/// is unwrapped rather than rendered, because `reconcile` re-attributes it to a
/// key and the rendered form already names the provider.
fn whole_batch_reason(err: DevError) -> String {
    match err {
        DevError::SecretProviderFailed { reason, .. } => reason,
        other => other.to_string(),
    }
}

/// Build the error for a provider name that is neither registered nor backed by
/// a plugin.
fn unknown_provider_error(key: &str, provider: &str, known: &[&str]) -> DevError {
    let known = if known.is_empty() {
        "no providers are registered".to_string()
    } else {
        format!("known providers are {}", known.join(", "))
    };
    DevError::SecretReference {
        key: key.to_string(),
        reason: format!(
            "uses unknown provider `{provider}`; {known}; or put an executable \
             `dev-secret-{provider}` on PATH"
        ),
    }
}

/// Whether a name can be joined to a directory without escaping it.
fn is_single_path_component(name: &str) -> bool {
    !name.is_empty()
        && !name.chars().any(char::is_whitespace)
        && matches!(
            Path::new(name).components().collect::<Vec<_>>().as_slice(),
            [Component::Normal(component)] if *component == OsStr::new(name)
        )
}

/// Follows symlinks: a symlink to an executable is executable.
pub(crate) fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Test double for [`SecretProvider`]. Answers from a fixed map and counts its
/// `resolve` calls, which is what the up-path tests read to prove resolution
/// never fires when a container is reused.
///
/// [`ProviderRegistry::register`] takes ownership, so a test registers a clone
/// and asserts against the original: every piece of shared state is behind an
/// `Arc`.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct FakeProvider {
    name: &'static str,
    /// Env var key to the value this double answers with.
    values: BTreeMap<String, String>,
    /// Answer a key that is not in `values` with a value derived from the key.
    answers_unknown: bool,
    /// These keys come back as `KeyFailure`s while the rest of the batch resolves.
    fails_for: Vec<String>,
    /// These keys come back as neither a value nor a failure, which is the
    /// provider bug `reconcile` has to catch. Off unless a test asks for it.
    omits: Vec<String>,
    /// Values for keys nobody asked for, which `reconcile` has to ignore.
    unasked: Vec<(String, String)>,
    /// The batch as a whole fails with this reason, the way an uninstalled `op` does.
    batch_failure: Option<String>,
    /// Answers `supports_fallback`, the way `OpProvider` does.
    supports_fallback: bool,
    /// Bumped once per `resolve` call, never once per ref.
    calls: Arc<AtomicUsize>,
    /// Every batch handed to `resolve`, in call order.
    batches: Arc<Mutex<Vec<Vec<SecretRef>>>>,
}

#[cfg(test)]
impl FakeProvider {
    /// Answers every key with a value derived from the key, so a test that only
    /// cares about the call count needs no fixture.
    pub(crate) fn answers_everything() -> Self {
        FakeProvider {
            name: "fake",
            values: BTreeMap::new(),
            answers_unknown: true,
            fails_for: Vec::new(),
            omits: Vec::new(),
            unasked: Vec::new(),
            batch_failure: None,
            supports_fallback: false,
            calls: Arc::new(AtomicUsize::new(0)),
            batches: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Answers from a fixed map. A key not in the map is a `KeyFailure`, the way
    /// a real provider reports an item it cannot find.
    pub(crate) fn answering(values: &[(&str, &str)]) -> Self {
        FakeProvider {
            values: values
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect(),
            answers_unknown: false,
            ..FakeProvider::answers_everything()
        }
    }

    /// Answers everything except `key`. The double for the `optional` path,
    /// where a failed secret is omitted rather than fatal.
    pub(crate) fn failing_for(key: &str) -> Self {
        FakeProvider {
            fails_for: vec![key.to_string()],
            ..FakeProvider::answers_everything()
        }
    }

    /// The whole batch fails, the way `op` does when it is not installed. The
    /// registry expands this into a `KeyFailure` per key, which `failing_for`
    /// does not exercise.
    pub(crate) fn unavailable(reason: &str) -> Self {
        FakeProvider {
            batch_failure: Some(reason.to_string()),
            ..FakeProvider::answers_everything()
        }
    }

    /// Counts and records, answers nothing. For tests where `resolve` must not
    /// fire, so an unexpected call surfaces in `calls()` and downstream both.
    pub(crate) fn recording() -> Self {
        FakeProvider::answering(&[])
    }

    pub(crate) fn also_failing_for(mut self, key: &str) -> Self {
        self.fails_for.push(key.to_string());
        self
    }

    /// Answers neither a value nor a failure for `key`.
    pub(crate) fn omitting(mut self, key: &str) -> Self {
        self.omits.push(key.to_string());
        self
    }

    /// Answers `key` even when the batch did not ask for it.
    pub(crate) fn answering_unasked(mut self, key: &str, value: &str) -> Self {
        self.unasked.push((key.to_string(), value.to_string()));
        self
    }

    pub(crate) fn named(mut self, name: &'static str) -> Self {
        self.name = name;
        self
    }

    pub(crate) fn supporting_fallback(mut self) -> Self {
        self.supports_fallback = true;
        self
    }

    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    pub(crate) fn batches(&self) -> Vec<Vec<SecretRef>> {
        self.batches.lock().unwrap().clone()
    }

    /// The keys of each batch, which is what most assertions actually want.
    pub(crate) fn batch_keys(&self) -> Vec<Vec<String>> {
        self.batches()
            .iter()
            .map(|batch| batch.iter().map(|r| r.key().to_string()).collect())
            .collect()
    }

    fn answer(&self, secret: &SecretRef, batch: &mut ResolvedBatch) {
        let key = secret.key();
        if self.omits.iter().any(|omitted| omitted == key) {
            return;
        }
        if self.fails_for.iter().any(|failed| failed == key) {
            batch.push_failure(key, format!("fake provider was told to fail `{key}`"));
        } else if let Some(value) = self.values.get(key) {
            batch.push_value(key, SecretValue::new(value.as_str()));
        } else if self.answers_unknown {
            batch.push_value(key, SecretValue::new(format!("value-for-{key}")));
        } else {
            batch.push_failure(key, format!("fake provider has no fixture for `{key}`"));
        }
    }
}

#[cfg(test)]
impl Default for FakeProvider {
    fn default() -> Self {
        FakeProvider::answers_everything()
    }
}

#[cfg(test)]
impl SecretProvider for FakeProvider {
    fn name(&self) -> &str {
        self.name
    }

    // Counting and recording happen at call time, not first poll, so the
    // `MutexGuard` never enters the future and the future stays `Send`.
    fn resolve<'a>(&'a self, refs: &'a [SecretRef]) -> BoxFut<'a, ResolvedBatch> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.batches.lock().unwrap().push(refs.to_vec());
        Box::pin(async move {
            if let Some(reason) = &self.batch_failure {
                return Err(DevError::SecretProviderFailed {
                    provider: self.name.to_string(),
                    reason: reason.clone(),
                });
            }
            let mut batch = ResolvedBatch::new();
            for secret in refs {
                self.answer(secret, &mut batch);
            }
            for (key, value) in &self.unasked {
                batch.push_value(key.as_str(), SecretValue::new(value.as_str()));
            }
            Ok(batch)
        })
    }

    fn supports_fallback(&self) -> bool {
        self.supports_fallback
    }
}

#[cfg(test)]
mod tests {
    use super::super::fallback::FakeFallbackStore;
    use super::*;
    use std::ffi::OsString;
    use tempfile::TempDir;

    /// A double answering `value-for-<key>` under the name a test registers it by.
    fn fake(name: &'static str) -> FakeProvider {
        FakeProvider::answers_everything().named(name)
    }

    fn secret_ref(key: &str, provider: &str) -> SecretRef {
        SecretRef::new(key, provider, "a/b/c").unwrap()
    }

    fn optional_ref(key: &str, provider: &str) -> SecretRef {
        secret_ref(key, provider).with_optional(true)
    }

    fn plugin_path_of(dirs: &[&Path]) -> PluginPath {
        let joined: OsString = std::env::join_paths(dirs).unwrap();
        PluginPath::from_os_str(&joined)
    }

    fn empty_registry() -> ProviderRegistry {
        ProviderRegistry::empty(Path::new("/workspace"), PluginPath::default())
    }

    fn registry_with(provider: FakeProvider) -> ProviderRegistry {
        let mut registry = empty_registry();
        registry.register(Box::new(provider));
        registry
    }

    fn plant(dir: &Path, name: &str, mode: u32) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    /// An executable `/bin/sh` fixture, for the tests that reach the plugin arm.
    fn plant_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn registered_provider_resolves_to_its_implementation() {
        let registry = registry_with(fake("stub"));
        match registry.lookup("KEY", "stub").unwrap() {
            ProviderLookup::BuiltIn(provider) => assert_eq!(provider.name(), "stub"),
            ProviderLookup::Plugin(binary) => panic!("expected a built-in, got {binary:?}"),
        }
    }

    #[test]
    fn register_stores_under_the_providers_own_name_and_replaces_a_repeat() {
        let mut registry = empty_registry();
        registry.register(Box::new(fake("op")));
        registry.register(Box::new(fake("env")));
        assert_eq!(registry.known_names(), vec!["env", "op"]);

        registry.register(Box::new(fake("op")));
        assert_eq!(registry.known_names(), vec!["env", "op"]);
    }

    #[test]
    fn unknown_provider_error_names_key_and_provider() {
        let registry = empty_registry();
        let msg = format!("{}", registry.lookup("KEY", "opp").unwrap_err());
        assert!(msg.contains("KEY"), "names the key: {msg}");
        assert!(msg.contains("opp"), "names the provider: {msg}");
        assert!(msg.contains("dev-secret-opp"), "names the plugin: {msg}");
        assert!(!msg.contains("a/b/c"), "no reference body: {msg}");
    }

    #[test]
    fn unknown_provider_error_lists_the_registered_names() {
        let mut registry = registry_with(fake("op"));
        registry.register(Box::new(fake("env")));
        let msg = format!("{}", registry.lookup("KEY", "opp").unwrap_err());
        assert!(msg.contains("env, op"), "lists sorted names: {msg}");
    }

    #[test]
    fn plugin_fallback_finds_dev_secret_binary_in_injected_path() {
        let dir = TempDir::new().unwrap();
        let planted = plant(dir.path(), "dev-secret-foo", 0o755);
        let registry =
            ProviderRegistry::with_builtins_in(Path::new("/w"), plugin_path_of(&[dir.path()]));
        match registry.lookup("KEY", "foo").unwrap() {
            ProviderLookup::Plugin(binary) => {
                assert_eq!(binary.provider, "foo");
                assert_eq!(binary.path, planted);
            }
            ProviderLookup::BuiltIn(_) => panic!("expected a plugin"),
        }
    }

    #[test]
    fn plugin_fallback_ignores_non_executable_file() {
        let dir = TempDir::new().unwrap();
        plant(dir.path(), "dev-secret-foo", 0o644);
        let registry = ProviderRegistry::empty(Path::new("/w"), plugin_path_of(&[dir.path()]));
        assert!(registry.lookup("KEY", "foo").is_err());
    }

    #[test]
    fn plugin_fallback_ignores_directory() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("dev-secret-foo")).unwrap();
        let registry = ProviderRegistry::empty(Path::new("/w"), plugin_path_of(&[dir.path()]));
        assert!(registry.lookup("KEY", "foo").is_err());
    }

    #[test]
    fn plugin_fallback_skips_empty_path_entries() {
        let dir = TempDir::new().unwrap();
        plant(dir.path(), "dev-secret-foo", 0o755);
        let path = PluginPath::from_os_str(OsStr::new(":"));
        assert!(path.find("dev-secret-foo").is_none());
        let _ = dir;
    }

    #[test]
    fn provider_name_with_path_separator_never_touches_the_filesystem() {
        let dir = TempDir::new().unwrap();
        let inner = dir.path().join("inner");
        std::fs::create_dir(&inner).unwrap();
        plant(dir.path(), "dev-secret-evil", 0o755);
        let registry = ProviderRegistry::empty(Path::new("/w"), plugin_path_of(&[&inner]));

        for name in ["../evil", "sub/evil", "/absolute", ".."] {
            assert!(
                registry.lookup("KEY", name).is_err(),
                "`{name}` escaped the search directory"
            );
        }
    }

    #[test]
    fn provider_name_with_whitespace_is_rejected() {
        let dir = TempDir::new().unwrap();
        plant(dir.path(), "dev-secret-my provider", 0o755);
        let registry = ProviderRegistry::empty(Path::new("/w"), plugin_path_of(&[dir.path()]));
        let msg = format!("{}", registry.lookup("KEY", "my provider").unwrap_err());
        assert!(msg.contains("my provider"), "names the provider: {msg}");
    }

    #[test]
    fn plugin_lookup_never_reads_process_path() {
        let dir = TempDir::new().unwrap();
        let registry = ProviderRegistry::empty(Path::new("/w"), plugin_path_of(&[dir.path()]));
        assert!(registry.lookup("KEY", "sh").is_err());
        assert!(registry.lookup("KEY", "env").is_err());
    }

    #[test]
    fn batch_debug_hides_values() {
        let mut batch = ResolvedBatch::new();
        batch.push_value("TOKEN", SecretValue::new("hunter2"));
        batch.push_failure("OTHER", "no such item in the vault");
        let out = format!("{batch:?}");
        assert!(out.contains("TOKEN"), "keeps the key: {out}");
        assert!(out.contains("***"), "redacts: {out}");
        assert!(!out.contains("hunter2"), "leaked the value: {out}");
    }

    /// Callers resolve whatever subset a resolve time selects without
    /// checking it is non-empty, so no refs has to mean no provider call.
    #[tokio::test]
    async fn no_refs_call_no_provider() {
        let stub = fake("stub");
        let registry = registry_with(stub.clone());
        assert!(registry.resolve_all(&[]).await.unwrap().values.is_empty());
        assert_eq!(stub.calls(), 0);
    }

    #[tokio::test]
    async fn one_resolve_call_per_provider_per_batch() {
        let stub = fake("stub");
        let registry = registry_with(stub.clone());
        let refs = vec![
            secret_ref("A", "stub"),
            secret_ref("B", "stub"),
            secret_ref("C", "stub"),
        ];
        registry.resolve_all(&refs).await.unwrap();

        assert_eq!(stub.calls(), 1);
        let batches = stub.batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 3);
    }

    #[tokio::test]
    async fn two_providers_get_one_call_each() {
        let one = fake("p1");
        let two = fake("p2");
        let mut registry = registry_with(one.clone());
        registry.register(Box::new(two.clone()));
        let refs = vec![
            secret_ref("A", "p1"),
            secret_ref("B", "p2"),
            secret_ref("C", "p1"),
        ];
        registry.resolve_all(&refs).await.unwrap();

        assert_eq!(one.calls(), 1);
        assert_eq!(two.calls(), 1);
        assert_eq!(one.batches()[0].len(), 2);
        assert_eq!(two.batches()[0].len(), 1);
    }

    #[tokio::test]
    async fn results_follow_declaration_order() {
        let mut registry = registry_with(fake("p1"));
        registry.register(Box::new(fake("p2")));
        let refs = vec![
            secret_ref("A", "p1"),
            secret_ref("B", "p2"),
            secret_ref("C", "p1"),
        ];
        let pairs = registry.resolve_all(&refs).await.unwrap().values;

        let keys: Vec<&str> = pairs.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, vec!["A", "B", "C"]);
        assert_eq!(pairs[0].1.expose(), "value-for-A");
    }

    #[tokio::test]
    async fn optional_key_failure_is_omitted() {
        let registry = registry_with(FakeProvider::failing_for("B").named("stub"));
        let refs = vec![
            secret_ref("A", "stub"),
            optional_ref("B", "stub"),
            secret_ref("C", "stub"),
        ];
        let pairs = registry.resolve_all(&refs).await.unwrap().values;

        let keys: Vec<&str> = pairs.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, vec!["A", "C"]);
    }

    #[tokio::test]
    async fn required_key_failure_is_fatal() {
        let registry = registry_with(FakeProvider::failing_for("B").named("stub"));
        let refs = vec![secret_ref("A", "stub"), secret_ref("B", "stub")];
        let err = registry.resolve_all(&refs).await.unwrap_err();

        assert!(matches!(err, DevError::SecretResolution { .. }));
        let msg = format!("{err}");
        assert!(msg.contains('B'), "names the key: {msg}");
        assert!(msg.contains("stub"), "names the provider: {msg}");
        assert!(msg.contains("told to fail"), "carries the reason: {msg}");
        assert!(!msg.contains("value-for-A"), "leaked a value: {msg}");
    }

    #[tokio::test]
    async fn whole_batch_error_still_respects_optional() {
        let stub = FakeProvider::unavailable("op is not installed").named("stub");
        let registry = registry_with(stub);
        let refs = vec![optional_ref("A", "stub"), optional_ref("B", "stub")];
        assert!(registry.resolve_all(&refs).await.unwrap().values.is_empty());
    }

    #[tokio::test]
    async fn whole_batch_error_is_fatal_for_a_required_key() {
        let stub = FakeProvider::unavailable("op is not signed in").named("stub");
        let registry = registry_with(stub);
        let refs = vec![optional_ref("A", "stub"), secret_ref("B", "stub")];
        let err = registry.resolve_all(&refs).await.unwrap_err();

        assert!(
            matches!(err, DevError::SecretResolution { ref key, .. } if key == "B"),
            "wrong variant or key: {err:?}"
        );
        let msg = format!("{err}");
        assert!(msg.contains("op is not signed in"), "carries reason: {msg}");
    }

    #[tokio::test]
    async fn missing_key_in_batch_is_a_failure() {
        let registry = registry_with(fake("stub").omitting("B"));
        let refs = vec![secret_ref("A", "stub"), secret_ref("B", "stub")];
        let err = registry.resolve_all(&refs).await.unwrap_err();

        let msg = format!("{err}");
        assert!(msg.contains('B'), "names the key: {msg}");
        assert!(msg.contains(NO_VALUE_RETURNED), "says why: {msg}");
    }

    #[tokio::test]
    async fn extra_key_in_batch_is_ignored() {
        let registry = registry_with(fake("stub").answering_unasked("UNASKED", "x"));
        let refs = vec![secret_ref("A", "stub")];
        let pairs = registry.resolve_all(&refs).await.unwrap().values;

        let keys: Vec<&str> = pairs.iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, vec!["A"]);
    }

    #[tokio::test]
    async fn two_invocations_call_the_provider_twice() {
        let stub = fake("stub");
        let registry = registry_with(stub.clone());
        let refs = vec![secret_ref("A", "stub")];
        registry.resolve_all(&refs).await.unwrap();
        registry.resolve_all(&refs).await.unwrap();

        assert_eq!(stub.calls(), 2);
    }

    #[tokio::test]
    async fn unknown_provider_fails_resolve_all_even_for_an_optional_ref() {
        let registry = empty_registry();
        let refs = vec![optional_ref("A", "nope")];
        let err = registry.resolve_all(&refs).await.unwrap_err();
        assert!(matches!(err, DevError::SecretReference { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn plugin_arm_runs_the_dev_secret_binary() {
        let dir = TempDir::new().unwrap();
        plant_script(
            dir.path(),
            "dev-secret-foo",
            "cat >/dev/null\necho '{\"version\":1,\"secrets\":[{\"key\":\"A\",\"value\":\"alpha\"}]}'",
        );
        let registry = ProviderRegistry::empty(dir.path(), plugin_path_of(&[dir.path()]));
        let pairs = registry
            .resolve_all(&[secret_ref("A", "foo")])
            .await
            .unwrap()
            .values;

        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, "A");
        assert_eq!(pairs[0].1.expose(), "alpha");
    }

    #[tokio::test]
    async fn a_failing_plugin_becomes_a_key_failure_the_registry_owns() {
        let dir = TempDir::new().unwrap();
        plant_script(dir.path(), "dev-secret-foo", "exit 3");
        let registry = ProviderRegistry::empty(dir.path(), plugin_path_of(&[dir.path()]));

        assert!(
            registry
                .resolve_all(&[optional_ref("A", "foo")])
                .await
                .unwrap()
                .values
                .is_empty()
        );

        let err = registry
            .resolve_all(&[secret_ref("A", "foo")])
            .await
            .unwrap_err();
        let msg = format!("{err}");
        assert!(matches!(err, DevError::SecretResolution { .. }), "{msg}");
        assert!(msg.contains("dev-secret-foo"), "names the plugin: {msg}");
        assert!(msg.contains("code 3"), "names the exit code: {msg}");
    }

    #[test]
    fn registry_keeps_the_workspace_it_was_built_with() {
        let registry = ProviderRegistry::with_builtins(
            Path::new("/workspace"),
            super::super::DEFAULT_OP_TIMEOUT,
        );
        assert_eq!(registry.workspace(), Path::new("/workspace"));
        assert_eq!(
            registry.known_names(),
            vec!["env", "exec", "file", "keychain", "op"]
        );
    }

    #[test]
    fn op_is_the_only_built_in_that_supports_the_fallback() {
        let registry = ProviderRegistry::with_builtins(
            Path::new("/workspace"),
            super::super::DEFAULT_OP_TIMEOUT,
        );
        let supporting: Vec<&str> = registry
            .known_names()
            .into_iter()
            .filter(|name| match registry.lookup("KEY", name).unwrap() {
                ProviderLookup::BuiltIn(provider) => provider.supports_fallback(),
                ProviderLookup::Plugin(_) => false,
            })
            .collect();
        assert_eq!(supporting, ["op"]);
    }

    fn op_registry(provider: FakeProvider, store: &FakeFallbackStore) -> ProviderRegistry {
        registry_with(provider.named("op").supporting_fallback())
            .with_fallback(Box::new(store.clone()))
    }

    fn key_of(key: &str, provider: &str) -> FallbackKey {
        fallback_key(&secret_ref(key, provider))
    }

    #[tokio::test]
    async fn a_whole_batch_failure_serves_the_saved_value_and_records_the_use() {
        let store =
            FakeFallbackStore::new().with_saved(key_of("A", "op"), "saved-sentinel", 1_782_000_000);
        let registry = op_registry(FakeProvider::unavailable("op is not signed in"), &store);
        let resolution = registry
            .resolve_all(&[secret_ref("A", "op")])
            .await
            .unwrap();

        assert_eq!(resolution.values[0].1.expose(), "saved-sentinel");
        assert_eq!(
            resolution.report.uses,
            vec![FallbackUse {
                key: "A".into(),
                provider: "op".into(),
                saved_at: 1_782_000_000,
                reason: "op is not signed in".into(),
            }]
        );
    }

    #[tokio::test]
    async fn a_good_resolve_saves_the_values_with_a_timestamp() {
        let store = FakeFallbackStore::new();
        let registry = op_registry(FakeProvider::answering(&[("A", "alpha")]), &store);
        registry
            .resolve_all(&[secret_ref("A", "op")])
            .await
            .unwrap();

        let saved = store.saved();
        let item = &saved[&key_of("A", "op")];
        assert_eq!(item.value.expose(), "alpha");
        assert!(item.saved_at > 0);
    }

    #[tokio::test]
    async fn a_save_error_keeps_the_values_and_adds_one_store_warning() {
        let store = FakeFallbackStore::new().failing_save("keychain locked");
        let registry = op_registry(FakeProvider::answering(&[("A", "alpha")]), &store);
        let resolution = registry
            .resolve_all(&[secret_ref("A", "op")])
            .await
            .unwrap();

        assert_eq!(resolution.values[0].1.expose(), "alpha");
        let warnings = resolution.report.warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("could not save"), "{warnings:?}");
    }

    #[tokio::test]
    async fn a_load_error_warns_and_every_key_fails_as_before() {
        let store = FakeFallbackStore::new().failing_load("keychain locked");
        let registry = op_registry(FakeProvider::unavailable("op is down"), &store);

        let optional = registry
            .resolve_all(&[optional_ref("A", "op")])
            .await
            .unwrap();
        assert!(optional.values.is_empty());
        let warnings = optional.report.warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("could not read"), "{warnings:?}");

        let err = registry
            .resolve_all(&[secret_ref("A", "op")])
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("op is down"), "{err}");
    }

    #[tokio::test]
    async fn a_value_too_long_to_save_is_named_by_its_variable() {
        let store = FakeFallbackStore::new().with_max_value_len(4);
        let registry = op_registry(
            FakeProvider::answering(&[("LONG_TOKEN", "long-sentinel"), ("B", "ok")]),
            &store,
        );
        let resolution = registry
            .resolve_all(&[
                secret_ref("LONG_TOKEN", "op"),
                SecretRef::new("B", "op", "d/e/f").unwrap(),
            ])
            .await
            .unwrap();

        let warnings = resolution.report.warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("`LONG_TOKEN`"), "{warnings:?}");
        assert!(warnings[0].contains("13 bytes"), "{warnings:?}");
        assert!(!warnings[0].contains("long-sentinel"), "{warnings:?}");
        assert!(!warnings[0].contains("a/b/c"), "{warnings:?}");
        assert_eq!(store.saved().len(), 1);
    }

    #[tokio::test]
    async fn a_value_the_provider_returned_unasked_is_never_saved() {
        let store = FakeFallbackStore::new();
        let registry = op_registry(
            FakeProvider::answering(&[("A", "alpha")]).answering_unasked("EXTRA", "extra-value"),
            &store,
        );
        registry
            .resolve_all(&[secret_ref("A", "op")])
            .await
            .unwrap();

        let saved = store.saved();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[&key_of("A", "op")].value.expose(), "alpha");
    }

    #[tokio::test]
    async fn a_group_makes_one_save_call_and_one_load_call() {
        let refs = vec![secret_ref("A", "op"), secret_ref("B", "op")];

        let store = FakeFallbackStore::new();
        let registry = op_registry(FakeProvider::answers_everything(), &store);
        registry.resolve_all(&refs).await.unwrap();
        assert_eq!((store.save_calls(), store.load_calls()), (1, 0));

        let store = FakeFallbackStore::new()
            .with_saved(key_of("A", "op"), "a", 1)
            .with_saved(key_of("B", "op"), "b", 1);
        let registry = op_registry(FakeProvider::unavailable("down"), &store);
        registry.resolve_all(&refs).await.unwrap();
        assert_eq!((store.save_calls(), store.load_calls()), (0, 1));
    }

    #[tokio::test]
    async fn a_per_key_failure_never_consults_the_store() {
        let store = FakeFallbackStore::new().with_saved(key_of("B", "op"), "saved", 1);
        let registry = op_registry(
            FakeProvider::answering(&[("A", "alpha")]).also_failing_for("B"),
            &store,
        );
        let err = registry
            .resolve_all(&[secret_ref("A", "op"), secret_ref("B", "op")])
            .await
            .unwrap_err();

        assert!(matches!(err, DevError::SecretResolution { ref key, .. } if key == "B"));
        assert_eq!(store.load_calls(), 0);
    }

    #[tokio::test]
    async fn only_the_op_group_falls_back_beside_a_failing_other_group() {
        let store = FakeFallbackStore::new()
            .with_saved(key_of("A", "op"), "saved-a", 1)
            .with_saved(key_of("B", "fake"), "saved-b", 1);
        let mut registry = op_registry(FakeProvider::unavailable("op down"), &store);
        registry.register(Box::new(
            FakeProvider::unavailable("fake down").named("fake"),
        ));
        let refs = vec![secret_ref("A", "op"), optional_ref("B", "fake")];
        let resolution = registry.resolve_all(&refs).await.unwrap();

        let keys: Vec<&str> = resolution
            .report
            .uses
            .iter()
            .map(|u| u.key.as_str())
            .collect();
        assert_eq!(keys, vec!["A"]);
        assert_eq!(resolution.values.len(), 1);
    }

    #[tokio::test]
    async fn nothing_cacheable_means_no_store_calls() {
        let store = FakeFallbackStore::new();
        let mut registry = op_registry(FakeProvider::answers_everything(), &store);
        registry.register(Box::new(fake("other")));
        let refs = vec![
            secret_ref("A", "other"),
            secret_ref("B", "op").with_cache(false),
        ];
        registry.resolve_all(&refs).await.unwrap();
        assert_eq!((store.save_calls(), store.load_calls()), (0, 0));

        let down = FakeFallbackStore::new();
        let registry = op_registry(FakeProvider::unavailable("down"), &down);
        registry
            .resolve_all(&[optional_ref("B", "op").with_cache(false)])
            .await
            .unwrap();
        assert_eq!((down.save_calls(), down.load_calls()), (0, 0));
    }

    #[tokio::test]
    async fn no_refs_make_no_store_calls() {
        let store = FakeFallbackStore::new();
        let registry = op_registry(FakeProvider::answers_everything(), &store);
        registry.resolve_all(&[]).await.unwrap();
        assert_eq!((store.save_calls(), store.load_calls()), (0, 0));
    }

    #[tokio::test]
    async fn a_provider_without_fallback_support_never_touches_the_store() {
        let store = FakeFallbackStore::new().with_saved(key_of("A", "op"), "saved", 1);
        let live = registry_with(FakeProvider::answers_everything().named("op"))
            .with_fallback(Box::new(store.clone()));
        live.resolve_all(&[secret_ref("A", "op")]).await.unwrap();
        let down = registry_with(FakeProvider::unavailable("down").named("op"))
            .with_fallback(Box::new(store.clone()));
        down.resolve_all(&[secret_ref("A", "op")])
            .await
            .unwrap_err();

        assert_eq!((store.save_calls(), store.load_calls()), (0, 0));
    }

    #[tokio::test]
    async fn fake_provider_answers_from_its_fixture() {
        let provider = FakeProvider::answering(&[("A", "alpha")]);
        let refs = vec![secret_ref("A", "fake")];
        let batch = provider.resolve(&refs).await.unwrap();

        assert_eq!(batch.values()[0].0, "A");
        assert_eq!(batch.values()[0].1.expose(), "alpha");
        assert!(batch.failures().is_empty());
    }

    #[tokio::test]
    async fn fake_provider_counts_one_call_per_batch() {
        let provider = FakeProvider::answers_everything();
        let refs = vec![
            secret_ref("A", "fake"),
            secret_ref("B", "fake"),
            secret_ref("C", "fake"),
        ];
        provider.resolve(&refs).await.unwrap();
        assert_eq!(provider.calls(), 1);

        provider.resolve(&refs).await.unwrap();
        assert_eq!(provider.calls(), 2);
    }

    #[tokio::test]
    async fn fake_provider_counts_a_future_that_is_never_awaited() {
        let provider = FakeProvider::answers_everything();
        let refs = vec![secret_ref("A", "fake")];
        drop(provider.resolve(&refs));

        assert_eq!(provider.calls(), 1, "counts at call time, not first poll");
    }

    #[tokio::test]
    async fn fake_provider_records_batch_membership() {
        let provider = FakeProvider::answers_everything();
        let refs = vec![
            secret_ref("A", "fake"),
            secret_ref("B", "fake"),
            secret_ref("C", "fake"),
        ];
        provider.resolve(&refs).await.unwrap();

        assert_eq!(provider.batch_keys(), vec![vec!["A", "B", "C"]]);
        assert_eq!(provider.batches()[0], refs);
    }

    #[tokio::test]
    async fn fake_provider_answers_in_input_order() {
        let provider = FakeProvider::answering(&[("B", "beta"), ("A", "alpha")]);
        let refs = vec![secret_ref("B", "fake"), secret_ref("A", "fake")];
        let batch = provider.resolve(&refs).await.unwrap();

        let keys: Vec<&str> = batch.values().iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, vec!["B", "A"]);
    }

    #[tokio::test]
    async fn fake_provider_shares_its_counter_with_a_clone() {
        let provider = FakeProvider::answers_everything();
        let registered = provider.clone();
        let refs = vec![secret_ref("A", "fake")];
        registered.resolve(&refs).await.unwrap();

        assert_eq!(provider.calls(), 1);
        assert_eq!(provider.batch_keys(), vec![vec!["A"]]);
    }

    #[tokio::test]
    async fn fake_provider_fails_one_key_and_answers_the_rest() {
        let provider = FakeProvider::failing_for("B");
        let refs = vec![
            secret_ref("A", "fake"),
            secret_ref("B", "fake"),
            secret_ref("C", "fake"),
        ];
        let batch = provider.resolve(&refs).await.unwrap();

        let keys: Vec<&str> = batch.values().iter().map(|(key, _)| key.as_str()).collect();
        assert_eq!(keys, vec!["A", "C"]);
        assert_eq!(batch.failures().len(), 1);
        assert_eq!(batch.failures()[0].key, "B");
        assert!(batch.failures()[0].reason.contains('B'), "names the key");
        assert!(
            !batch.failures()[0].reason.contains("value-for"),
            "leaked a value: {}",
            batch.failures()[0].reason
        );
    }

    #[tokio::test]
    async fn fake_provider_fails_two_keys() {
        let provider = FakeProvider::failing_for("A").also_failing_for("B");
        let refs = vec![secret_ref("A", "fake"), secret_ref("B", "fake")];
        let batch = provider.resolve(&refs).await.unwrap();

        let failed: Vec<&str> = batch
            .failures()
            .iter()
            .map(|failure| failure.key.as_str())
            .collect();
        assert_eq!(failed, vec!["A", "B"]);
        assert!(batch.values().is_empty());
    }

    #[tokio::test]
    async fn fake_provider_unavailable_fails_the_whole_batch() {
        let provider = FakeProvider::unavailable("op is not installed").named("op");
        let refs = vec![secret_ref("A", "op"), secret_ref("B", "op")];
        let err = provider.resolve(&refs).await.unwrap_err();

        assert!(
            matches!(err, DevError::SecretProviderFailed { .. }),
            "{err:?}"
        );
        let msg = format!("{err}");
        assert!(msg.contains("op is not installed"), "carries reason: {msg}");
        assert!(!msg.contains("value-for"), "leaked a value: {msg}");
    }

    #[tokio::test]
    async fn fake_provider_recording_answers_nothing_but_still_counts() {
        let provider = FakeProvider::recording();
        let refs = vec![secret_ref("A", "fake")];
        let batch = provider.resolve(&refs).await.unwrap();

        assert_eq!(provider.calls(), 1);
        assert!(batch.values().is_empty());
        assert_eq!(batch.failures()[0].key, "A");
    }

    #[tokio::test]
    async fn fake_provider_answers_everything_without_a_fixture() {
        let batch = FakeProvider::default()
            .resolve(&[secret_ref("TOKEN", "fake")])
            .await
            .unwrap();

        assert_eq!(batch.values()[0].1.expose(), "value-for-TOKEN");
    }

    #[test]
    fn fake_provider_reports_the_name_it_was_given() {
        assert_eq!(FakeProvider::answers_everything().name(), "fake");
        assert_eq!(FakeProvider::answers_everything().named("op").name(), "op");
    }

    #[tokio::test]
    async fn fake_provider_ignores_the_optional_flag() {
        let provider = FakeProvider::failing_for("B");
        let refs = vec![optional_ref("B", "fake")];
        let batch = provider.resolve(&refs).await.unwrap();

        assert_eq!(batch.failures()[0].key, "B", "the registry owns `optional`");
    }

    #[tokio::test]
    async fn fake_provider_debug_of_a_resolved_value_is_redacted() {
        let provider = FakeProvider::answering(&[("A", "hunter2")]);
        let batch = provider.resolve(&[secret_ref("A", "fake")]).await.unwrap();

        let out = format!("{:?}", batch.values()[0].1);
        assert!(out.contains("***"), "redacts: {out}");
        assert!(!out.contains("hunter2"), "leaked the value: {out}");
    }

    #[test]
    fn the_trait_is_object_safe_and_the_registry_crosses_an_await() {
        let _: Box<dyn SecretProvider> = Box::new(FakeProvider::default());
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ProviderRegistry>();
        assert_send_sync::<Box<dyn SecretProvider>>();
    }
}
