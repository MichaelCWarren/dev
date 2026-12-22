pub mod base;
pub mod build;
pub mod config;
pub mod config_explain;
pub mod down;
pub mod exec;
pub mod forward;
pub mod global;
pub mod init;
pub mod list;
pub mod logs;
pub mod new;
pub mod open;
pub mod prune;
mod session_workspace;
pub mod shell;
pub mod ssh;
pub mod ssh_proxy;
pub mod status;
pub mod status_ports;
pub mod status_runtime;
pub mod up;
pub mod vscode;

/// Print each warning on its own line to `out`, which is stderr in production
/// and a buffer in tests that check what a command printed.
pub(crate) fn print_warnings(
    out: &mut dyn std::io::Write,
    warnings: impl IntoIterator<Item = String>,
) {
    for warning in warnings {
        // A warning that cannot be written has nowhere left to be reported.
        let _ = writeln!(out, "{warning}");
    }
}

/// The one place a command builds its production provider registry, so the
/// base-config secret settings and their warnings reach every command alike.
pub(crate) fn provider_registry_in(
    dev_home: &crate::util::paths::DevHome,
    workspace: &std::path::Path,
    warnings_out: &mut dyn std::io::Write,
) -> crate::devcontainer::secrets::ProviderRegistry {
    let store = crate::devcontainer::secrets::fallback::fallback_store_in(dev_home);
    provider_registry_with_store_in(dev_home, workspace, store, warnings_out)
}

/// [`provider_registry_in`] with the fallback store supplied, so tests reach
/// the `secrets.fallback` switch without a real keychain.
pub(crate) fn provider_registry_with_store_in(
    dev_home: &crate::util::paths::DevHome,
    workspace: &std::path::Path,
    store: Option<Box<dyn crate::devcontainer::secrets::fallback::FallbackStore>>,
    warnings_out: &mut dyn std::io::Write,
) -> crate::devcontainer::secrets::ProviderRegistry {
    let (settings, warnings) = crate::runtime::secret_settings_in(dev_home);
    print_warnings(warnings_out, warnings);
    let registry = crate::devcontainer::secrets::ProviderRegistry::with_builtins(
        workspace,
        settings.op_timeout,
    );
    match store {
        Some(store) if settings.fallback => registry.with_fallback(store),
        _ => registry,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devcontainer::secrets::SecretRef;
    use crate::devcontainer::secrets::fallback::{FakeFallbackStore, fallback_key};
    use crate::devcontainer::secrets::provider::FakeProvider;
    use crate::util::paths::DevHome;
    use std::path::Path;
    use tempfile::TempDir;

    fn op_token() -> SecretRef {
        SecretRef::new("TOKEN", "op", "vault/item/field").unwrap()
    }

    /// Builds the registry over `store` with a failing `op`, resolves one `op`
    /// secret, and returns what resolved and what was printed.
    async fn resolve_with_op_down(
        home: &DevHome,
        workspace: &Path,
        store: &FakeFallbackStore,
    ) -> (Vec<String>, String) {
        let mut out = Vec::new();
        let mut registry = provider_registry_with_store_in(
            home,
            workspace,
            Some(Box::new(store.clone())),
            &mut out,
        );
        registry.register(Box::new(
            FakeProvider::unavailable("op is down")
                .named("op")
                .supporting_fallback(),
        ));
        let values = match registry
            .resolve_all(&[op_token().with_optional(true)])
            .await
        {
            Ok(resolution) => resolution
                .values
                .into_iter()
                .map(|(_, value)| value.expose().to_string())
                .collect(),
            Err(err) => panic!("an optional secret never fails: {err}"),
        };
        (values, String::from_utf8(out).unwrap())
    }

    fn seeded_store() -> FakeFallbackStore {
        FakeFallbackStore::new().with_saved(fallback_key(&op_token()), "saved-sentinel", 1)
    }

    fn write_base(home: &DevHome, content: &str) {
        let base = home.base_config();
        std::fs::create_dir_all(base.parent().unwrap()).unwrap();
        std::fs::write(&base, content).unwrap();
    }

    #[tokio::test]
    async fn the_fallback_switch_in_the_base_config_leaves_the_store_unattached() {
        let dir = TempDir::new().unwrap();
        let home = DevHome::at(dir.path());
        write_base(
            &home,
            r#"{"secrets":{"fallback":false,"opTimeoutSeconds":"x"}}"#,
        );
        let store = seeded_store();

        let (values, printed) = resolve_with_op_down(&home, dir.path(), &store).await;

        assert!(values.is_empty(), "{values:?}");
        assert_eq!((store.save_calls(), store.load_calls()), (0, 0));
        assert!(printed.contains("secrets.opTimeoutSeconds"), "{printed}");
    }

    /// The fallback is opt-in: with the key unset in the base config, a
    /// project that turns it on gets no store either.
    #[tokio::test]
    async fn an_unset_base_config_attaches_no_store() {
        let dir = TempDir::new().unwrap();
        let home = DevHome::at(dir.path().join("home"));
        let workspace = dir.path().join("ws");
        std::fs::create_dir_all(workspace.join(".devcontainer")).unwrap();
        std::fs::write(
            workspace.join(".devcontainer/devcontainer.json"),
            r#"{"image":"x","secrets":{"fallback":true}}"#,
        )
        .unwrap();
        let store = seeded_store();

        let (values, printed) = resolve_with_op_down(&home, &workspace, &store).await;

        assert!(values.is_empty(), "{values:?}");
        assert_eq!((store.save_calls(), store.load_calls()), (0, 0));
        assert!(printed.is_empty(), "{printed}");
    }

    #[tokio::test]
    async fn a_project_layer_cannot_set_the_secret_settings() {
        let dir = TempDir::new().unwrap();
        let home = DevHome::at(dir.path().join("home"));
        write_base(&home, r#"{"secrets":{"fallback":true}}"#);
        let workspace = dir.path().join("ws");
        std::fs::create_dir_all(workspace.join(".devcontainer")).unwrap();
        std::fs::write(
            workspace.join(".devcontainer/devcontainer.json"),
            r#"{"image":"x","secrets":{"fallback":false,"opTimeoutSeconds":1}}"#,
        )
        .unwrap();
        let store = seeded_store();

        let (values, printed) = resolve_with_op_down(&home, &workspace, &store).await;

        assert_eq!(values, ["saved-sentinel"]);
        assert!(printed.is_empty(), "{printed}");
    }
}
