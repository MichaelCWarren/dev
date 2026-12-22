use std::path::Path;

use crate::cmux::agent;
use crate::cmux::{Cmux, SESSION_PILL_STYLE, SHELL_KEY, StatusGuard};
use crate::commands::exec::{ExitSignals, SignalSource, session_secrets};
use crate::commands::provider_registry_in;
use crate::commands::session_workspace::SessionWorkspace;
use crate::devcontainer::compose::load_workspace_config_or_warn;
use crate::devcontainer::config::DevcontainerConfig;
use crate::devcontainer::secrets::{ProviderRegistry, SecretValue};
use crate::error::DevError;
use crate::runtime::{
    ContainerInfo, ContainerRuntime, detect_runtime, find_running_container, resolve_remote_user,
};
use crate::session::{self, HostIdentity, SessionKind, SessionMarker};
use crate::util::paths::DevHome;
use crate::util::workspace_folder_name;

pub async fn run(
    workspace: &Path,
    runtime_override: Option<&str>,
    shell: Option<&str>,
) -> anyhow::Result<()> {
    let runtime = detect_runtime(runtime_override).await?;
    let dev_home = DevHome::current();
    let workspace = SessionWorkspace::find(runtime.as_ref(), workspace).await?;
    let registry = provider_registry_in(&dev_home, &workspace.owner, &mut std::io::stderr());
    let cmux = Cmux::detect(true);
    let exit_code = run_with_runtime(
        workspace,
        runtime.as_ref(),
        shell,
        &registry,
        &cmux,
        &dev_home,
    )
    .await?;

    if exit_code != 0 {
        std::process::exit(exit_code);
    }

    Ok(())
}

pub(crate) async fn run_with_runtime(
    workspace: impl Into<SessionWorkspace>,
    runtime: &dyn ContainerRuntime,
    shell: Option<&str>,
    registry: &ProviderRegistry,
    cmux: &Cmux,
    dev_home: &DevHome,
) -> anyhow::Result<i32> {
    let session_workspace = workspace.into();
    let workspace = session_workspace.owner.as_path();
    let container = running_container(runtime, workspace).await?;

    // Resolve remoteUser and workspaceFolder from config or image metadata
    let loaded = load_workspace_config_or_warn(dev_home, workspace, runtime.runtime_name());
    let config_path = loaded.as_ref().map(|(path, _)| path.as_path());
    let config = loaded.as_ref().map(|(_, config)| config);
    let config_user = config.and_then(|c| c.remote_user.as_deref());
    let pill_enabled =
        config.is_some_and(DevcontainerConfig::cmux_status_enabled) && cmux.available();
    let mut pill = cmux.guard(SHELL_KEY, pill_enabled);
    let user = resolve_remote_user(runtime, &container.image, config_user).await?;

    let shell_cmd = resolve_shell(runtime, &container.id, user.as_deref(), shell).await?;

    let workdir = session_workspace
        .workdir(runtime, &container.id, config, user.as_deref())
        .await?;

    // `exec` values are fetched each session, `up` values come from what `dev up`
    // stored, and `create` values are already in the container env.
    let mut secrets = session_secrets(
        runtime,
        &container.id,
        config_path,
        config,
        workspace,
        registry,
        dev_home,
    )
    .await?;

    // Held across the session: dropping it aborts the listener, and
    // `attend_session` returns on its own exit, an error and a signal, so there
    // is no path out of here that leaves a port open.
    let relay = start_agent_relay(config, cmux, runtime, &container, user.as_deref()).await;
    if let Some(relay) = &relay {
        secrets.extend(relay.env());
    }

    sweep_orphans(runtime, &container.id, user.as_deref()).await;

    let host = session::host_identity().await;
    let pill_ctx =
        SessionPillContext::new(workspace, runtime, &container, user.as_deref(), host.pid);
    // Before the entry paint, so a failure here leaves nothing to repaint.
    let signals = ExitSignals::watch()?;
    paint_session_pill(pill_enabled, &pill_ctx, true, &mut pill).await;
    let cmd = session_command(&shell_cmd, &workdir, &host);
    let exit_code = attend_session(
        &pill_ctx,
        &cmd,
        &workdir,
        &secrets,
        signals,
        &mut std::io::stderr(),
    )
    .await;
    paint_session_pill(pill_enabled, &pill_ctx, false, &mut pill).await;
    exit_code
}

/// Open the container agent relay for this session, or `None` to leave the
/// session exactly as it was before this feature existed.
///
/// Three things have to hold, and each rules out a different way of being
/// wrong: the project asked for it, this terminal has a cmux to report to,
/// and the runtime's host access descriptor says a container can reach a
/// loopback listener on the host. A relay the container cannot reach would
/// point cmux's wrapper at a dead end rather than fail cleanly.
async fn start_agent_relay(
    config: Option<&DevcontainerConfig>,
    cmux: &Cmux,
    runtime: &dyn ContainerRuntime,
    container: &ContainerInfo,
    user: Option<&str>,
) -> Option<agent::Relay> {
    if !config.is_some_and(DevcontainerConfig::cmux_agent_enabled)
        || !cmux.available()
        || runtime.host_access().host_callback().is_err()
    {
        return None;
    }
    let agents = agent::installed_agents(runtime, &container.id, user).await?;
    let relay = agent::start(runtime.host_access()).await?;
    agent::prepare_container(runtime, &container.id, user, &agents)
        .await
        .then_some(relay)
}

/// The pieces of a `dev shell` session that stay the same between painting
/// the pill on entry and again after `attend_session` returns, which also
/// reads it to hang up its own session.
struct SessionPillContext<'a> {
    workspace: &'a Path,
    runtime: &'a dyn ContainerRuntime,
    container: &'a ContainerInfo,
    user: Option<&'a str>,
    own_host_pid: u32,
}

impl<'a> SessionPillContext<'a> {
    fn new(
        workspace: &'a Path,
        runtime: &'a dyn ContainerRuntime,
        container: &'a ContainerInfo,
        user: Option<&'a str>,
        own_host_pid: u32,
    ) -> Self {
        Self {
            workspace,
            runtime,
            container,
            user,
            own_host_pid,
        }
    }
}

/// Recount live shells and update the pill: painted on entry (this session's
/// own marker not written yet) and again once `attend_session` returns
/// (this session's marker gone or going). `counting_self` is what tells the
/// two apart.
///
/// `enabled` is checked first, so a disabled pill never lists the session,
/// the same as before this feature existed. What each read means is
/// [`SessionPill`]'s to say.
async fn paint_session_pill(
    enabled: bool,
    ctx: &SessionPillContext<'_>,
    counting_self: bool,
    pill: &mut StatusGuard,
) {
    if !enabled {
        return;
    }
    let read = session::list_sessions(ctx.runtime, &ctx.container.id, ctx.user)
        .await
        .ok();
    match session_pill_action(
        read.as_deref(),
        ctx.own_host_pid,
        counting_self,
        &workspace_folder_name(ctx.workspace),
        ctx.runtime.runtime_name(),
    ) {
        SessionPill::Show(value) => pill.phase(&value, SESSION_PILL_STYLE),
        SessionPill::Clear => pill.clear(),
        SessionPill::Leave => {}
    }
    // The exit decision is carried out above, so the guard's `Drop` has
    // nothing left to do.
    if !counting_self {
        pill.disarm();
    }
}

/// What a read of the live session list tells a paint site to do.
///
/// The invariant every paint site shares: zero live shells is painted only
/// from evidence. A read that found none, and a workspace with no running
/// container, are both evidence of zero and clear the pill. A read that
/// failed is evidence of nothing, so the pill stays as it is and the next
/// read corrects it — a shell whose sibling's `docker exec` hiccuped keeps
/// its pill.
///
/// The second invariant, which `dev shell` is the only caller to need: a
/// session decides the pill's state at exactly two moments, entry and exit,
/// and each decision is carried out at the moment it is made. None is
/// deferred. The guard's `Drop` is the safety net for ending without ever
/// reaching the exit decision, and is never the mechanism for a decision that
/// was reached.
pub(crate) enum SessionPill {
    /// Paint this value.
    Show(String),
    /// Take the pill down.
    Clear,
    /// Leave whatever is up there alone.
    Leave,
}

/// Decide from one read of the session list: `None` is a read that failed.
///
/// Shared by both paint sites in this file and `dev status`'s repaint, so the
/// decision and the value's shape live in exactly one place.
pub(crate) fn session_pill_action(
    sessions: Option<&[(SessionMarker, bool)]>,
    own_host_pid: u32,
    counting_self: bool,
    workspace_name: &str,
    runtime_name: &str,
) -> SessionPill {
    let Some(sessions) = sessions else {
        return SessionPill::Leave;
    };
    let shells =
        session::count_other_live_shells(sessions, own_host_pid) + usize::from(counting_self);
    if shells == 0 {
        return SessionPill::Clear;
    }
    SessionPill::Show(pill_value(workspace_name, runtime_name, shells))
}

/// `<name> · <runtime>` for one shell, `<n> shells · <name> · <runtime>` for
/// more. The runtime stays in both forms so it does not vanish and reappear
/// as a second shell opens and closes.
fn pill_value(name: &str, runtime_name: &str, shells: usize) -> String {
    if shells > 1 {
        format!("{shells} shells · {name} · {runtime_name}")
    } else {
        format!("{name} · {runtime_name}")
    }
}

/// Before starting one more, collect the sessions whose clients are gone: this
/// is the moment the user is about to look at the container anyway, and an
/// orphaned `claude` burns a core until something ends it.
async fn sweep_orphans(runtime: &dyn ContainerRuntime, container_id: &str, user: Option<&str>) {
    session::report_sweep(session::sweep(runtime, container_id, user).await);
}

/// This workspace's running container, or the advice to start one.
async fn running_container(
    runtime: &dyn ContainerRuntime,
    workspace: &Path,
) -> anyhow::Result<ContainerInfo> {
    find_running_container(runtime, workspace)
        .await?
        .ok_or_else(|| {
            anyhow::anyhow!("No running container found for this workspace. Run `dev up` first.")
        })
}

/// The shell to open: the one `--shell` named, else the best of the usual three
/// the image actually has.
///
/// The probes carry no env. Asking whether `/bin/zsh` exists needs no secret,
/// and a provider prompt per candidate would be absurd.
async fn resolve_shell(
    runtime: &dyn ContainerRuntime,
    container_id: &str,
    user: Option<&str>,
    shell: Option<&str>,
) -> anyhow::Result<String> {
    if let Some(shell) = shell {
        return Ok(shell.to_string());
    }
    for candidate in ["/bin/zsh", "/bin/bash", "/bin/sh"] {
        let probe = vec!["test".to_string(), "-x".to_string(), candidate.to_string()];
        let result = runtime.exec(container_id, &probe, user, None, &[]).await?;
        if result.exit_code == 0 {
            return Ok(candidate.to_string());
        }
    }
    Ok("/bin/sh".to_string())
}

/// The command the container runs for an interactive session.
///
/// It records the session before entering the workspace so that a client dying
/// early still leaves something to collect, and `exec`s the login shell so the
/// user's shell is the process, not a child of a wrapper.
fn session_command(shell_cmd: &str, workdir: &str, host: &HostIdentity) -> Vec<String> {
    let quoted_workdir = single_quoted(workdir);
    let quoted_shell = single_quoted(shell_cmd);
    let register = session::register_script(SessionKind::Shell, host);
    vec![
        shell_cmd.to_string(),
        "-c".to_string(),
        format!(
            "{register}cd {quoted_workdir} || \
             {{ printf 'dev: could not enter %s\\n' {quoted_workdir} >&2; exit 1; }}; \
             exec {quoted_shell} -l"
        ),
    ]
}

/// Run the session, and end it if this process is told to go away first.
///
/// An exec carries no disconnect: were `dev` to exit on a signal without saying
/// anything, the daemon would keep the pty open and the container's shell —
/// with whatever it is running — would survive with nothing left to read it.
/// Dropping the interactive future restores the terminal, and the container
/// side is then hung up explicitly.
///
/// The Podman runtime runs `podman exec` as a child on a pty `dev` owns, so this
/// applies there too: dropping the future kills the podman client, and the
/// container-side exec it leaves behind is what the release by marker hangs up.
/// An error from the exec is released too, unless it never started, because a
/// broken stream mid-session leaves the shell running with nothing attached.
async fn attend_session(
    ctx: &SessionPillContext<'_>,
    cmd: &[String],
    workdir: &str,
    secrets: &[(String, SecretValue)],
    mut signals: impl SignalSource,
    warnings: &mut (dyn std::io::Write + Send),
) -> anyhow::Result<i32> {
    let mut exec =
        ctx.runtime
            .exec_interactive(&ctx.container.id, cmd, ctx.user, Some(workdir), secrets);
    // Closing the terminal is the common case, and the one that leaves no
    // other trace: the tty's foreground group is hung up, `dev` included.
    let signal = tokio::select! {
        exited = &mut exec => {
            // A session that ended on its own has nothing left to hang up, but
            // its record outlives it: the login shell `exec`s, so nothing of
            // `dev`'s is left in the container to clear it. Doing that here
            // keeps a closed shell from showing up as an abandoned one.
            if DevError::may_have_started(&exited) {
                release_own_session(ctx, warnings).await;
            }
            return exited.map_err(Into::into);
        }
        signal = signals.next() => signal,
    };

    drop(exec);
    release_own_session(ctx, warnings).await;
    // The status a shell reports for a signalled process.
    Ok(128 + signal)
}

async fn release_own_session(
    ctx: &SessionPillContext<'_>,
    warnings: &mut (dyn std::io::Write + Send),
) {
    session::release_own_sessions_bounded(
        ctx.runtime,
        &ctx.container.id,
        ctx.user,
        ctx.own_host_pid,
        warnings,
    )
    .await;
}

/// Wrap a value the caller supplied so the guest's shell reads it as one word.
///
/// Both values interpolated into the `-c` script come from outside this
/// process: the working directory is resolved from `workspaceFolder` or from
/// the `target=` segment of `workspaceMount`, and the shell can be named
/// outright with `--shell`. A path holding a space would otherwise be split
/// (`cd /workspaces/My Projects/repo` enters `/workspaces/My`), and one holding
/// `;` or a backtick would run as a command. Single quotes suppress every
/// expansion the shell performs, so only the quote itself needs escaping — by
/// closing the run, emitting a literal quote, and reopening.
fn single_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::{
        HostIdentity, SessionPill, SessionPillContext, attend_session, pill_value,
        run_with_runtime, session_command, session_pill_action, single_quoted,
    };
    use crate::cmux::Cmux;
    use crate::commands::exec::{ScriptedSignals, bounded_by_twice_the_budget};
    use crate::commands::session_workspace::SessionWorkspace;
    use crate::devcontainer::secrets::provider::{FakeProvider, PluginPath, ProviderRegistry};
    use crate::devcontainer::secrets::up_store::FakeUpStore;
    use crate::devcontainer::secrets::{SecretValue, expose, secrets_json};
    use crate::error::DevError;
    use crate::runtime::{
        AttachedExec, BoxFut, ContainerConfig, ContainerInfo, ContainerRuntime, ContainerState,
        ExecResult, ImageMetadata,
    };
    use crate::session::RELEASE_BUDGET;
    use crate::util::paths::DevHome;
    use crate::util::workspace::link_worktree;
    use crate::util::{workspace_folder_name, workspace_labels};
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    fn unused<T>() -> BoxFut<'static, T> {
        Box::pin(async { Err(DevError::Runtime("unused fake runtime method".into())) })
    }

    type SessionCall = (
        Vec<String>,
        Option<String>,
        Option<String>,
        Vec<(String, String)>,
    );

    type ExecCall = (
        Vec<String>,
        Option<String>,
        Option<String>,
        Vec<(String, String)>,
    );

    /// How the fake's interactive session ends.
    #[derive(Clone)]
    enum SessionEnd {
        Exits,
        Holds,
        Breaks,
        NeverStarts,
    }

    struct ShellFakeRuntime {
        containers: Vec<ContainerInfo>,
        sessions: Arc<Mutex<Vec<SessionCall>>>,
        execs: Arc<Mutex<Vec<ExecCall>>>,
        /// Stdout `dev`'s own session-bookkeeping execs (the sweep's and the
        /// release's reads) receive, standing in for the live session list a
        /// real container would report. `None` keeps the default of no other
        /// session, which every existing test relies on.
        machinery_reply: Option<String>,
        /// Session reads fail once the interactive session has run, standing
        /// in for a daemon that hiccups while a shell is on its way out.
        machinery_fails_after_session: bool,
        /// The same hiccup, but before the session runs, so the entry paint
        /// reads nothing and the exit paint reads cleanly.
        machinery_fails_before_session: bool,
        /// Session reads never answer once the interactive session has run.
        machinery_hangs_after_session: bool,
        session_end: SessionEnd,
        session_started: Arc<AtomicBool>,
        store: FakeUpStore,
    }

    impl ShellFakeRuntime {
        fn running_for(workspace: &Path, config_path: &Path) -> Self {
            Self {
                containers: vec![ContainerInfo {
                    id: "container-id".to_string(),
                    name: "container".to_string(),
                    state: ContainerState::Running,
                    labels: workspace_labels(workspace, Some(config_path))
                        .into_iter()
                        .collect(),
                    image: "ubuntu:24.04".to_string(),
                    ports: Vec::new(),
                }],
                sessions: Arc::new(Mutex::new(Vec::new())),
                execs: Arc::new(Mutex::new(Vec::new())),
                machinery_reply: None,
                machinery_fails_after_session: false,
                machinery_fails_before_session: false,
                machinery_hangs_after_session: false,
                session_end: SessionEnd::Exits,
                session_started: Arc::new(AtomicBool::new(false)),
                store: FakeUpStore::default(),
            }
        }

        fn storing(mut self, pairs: &[(&str, &str)]) -> Self {
            self.store = FakeUpStore::storing(pairs);
            self
        }

        /// Reads of the in-container up store.
        fn store_reads(&self) -> Vec<ExecCall> {
            FakeUpStore::reads(&self.execs.lock().unwrap(), |call| &call.0)
        }

        fn answering_machinery_with(mut self, reply: &str) -> Self {
            self.machinery_reply = Some(reply.to_string());
            self
        }

        fn failing_machinery_after_the_session(mut self) -> Self {
            self.machinery_fails_after_session = true;
            self
        }

        fn failing_machinery_before_the_session(mut self) -> Self {
            self.machinery_fails_before_session = true;
            self
        }

        fn hanging_machinery_after_the_session(mut self) -> Self {
            self.machinery_hangs_after_session = true;
            self
        }

        fn holding_the_session(mut self) -> Self {
            self.session_end = SessionEnd::Holds;
            self
        }

        fn failing_the_session(mut self) -> Self {
            self.session_end = SessionEnd::Breaks;
            self
        }

        fn refusing_the_session(mut self) -> Self {
            self.session_end = SessionEnd::NeverStarts;
            self
        }

        fn sessions(&self) -> Vec<SessionCall> {
            self.sessions.lock().unwrap().clone()
        }

        /// `dev`'s own bookkeeping execs: the sweep's and the release's reads,
        /// which must never be mistaken for a command the user asked for.
        fn session_execs(&self) -> Vec<ExecCall> {
            self.execs
                .lock()
                .unwrap()
                .iter()
                .filter(|(cmd, ..)| crate::session::is_session_machinery(cmd))
                .cloned()
                .collect()
        }
    }

    impl ContainerRuntime for ShellFakeRuntime {
        fn runtime_name(&self) -> &'static str {
            "docker"
        }

        fn pull_image(&self, _image: &str) -> BoxFut<'_, ()> {
            unused()
        }

        fn build_image(
            &self,
            _dockerfile: &str,
            _context: &Path,
            _tag: &str,
            _build_args: &HashMap<String, String>,
            _no_cache: bool,
            _verbose: bool,
        ) -> BoxFut<'_, ()> {
            unused()
        }

        fn create_container(&self, _config: &ContainerConfig) -> BoxFut<'_, String> {
            unused()
        }

        fn start_container(&self, _id: &str) -> BoxFut<'_, ()> {
            unused()
        }

        fn stop_container(&self, _id: &str) -> BoxFut<'_, ()> {
            unused()
        }

        fn remove_container(&self, _id: &str) -> BoxFut<'_, ()> {
            unused()
        }

        /// Answers the shell probe with status 0. Session-bookkeeping execs
        /// (the sweep's and the release's reads) get `machinery_reply`, so a
        /// test can stand in a sibling shell's marker without a real
        /// container; everything else gets no output, same as before this
        /// field existed.
        fn exec(
            &self,
            _id: &str,
            cmd: &[String],
            user: Option<&str>,
            workdir: Option<&str>,
            env: &[(String, SecretValue)],
        ) -> BoxFut<'_, ExecResult> {
            self.execs.lock().unwrap().push((
                cmd.to_vec(),
                user.map(str::to_string),
                workdir.map(str::to_string),
                expose(env),
            ));
            if let Some(reply) = self.store.answer(cmd) {
                return Box::pin(async move { Ok(reply) });
            }
            let machinery = crate::session::is_session_machinery(cmd);
            let started = self.session_started.load(Ordering::SeqCst);
            if machinery
                && ((self.machinery_fails_after_session && started)
                    || (self.machinery_fails_before_session && !started))
            {
                return Box::pin(async { Err(DevError::Runtime("session read failed".into())) });
            }
            if machinery && self.machinery_hangs_after_session && started {
                return Box::pin(std::future::pending());
            }
            let stdout = if machinery {
                self.machinery_reply.clone().unwrap_or_default()
            } else {
                String::new()
            };
            Box::pin(async move {
                Ok(ExecResult {
                    exit_code: 0,
                    stdout,
                    stderr: String::new(),
                })
            })
        }

        fn exec_interactive(
            &self,
            _id: &str,
            cmd: &[String],
            user: Option<&str>,
            workdir: Option<&str>,
            env: &[(String, SecretValue)],
        ) -> BoxFut<'_, i32> {
            self.session_started.store(true, Ordering::SeqCst);
            self.sessions.lock().unwrap().push((
                cmd.to_vec(),
                user.map(str::to_string),
                workdir.map(str::to_string),
                expose(env),
            ));
            let end = self.session_end.clone();
            Box::pin(async move {
                match end {
                    SessionEnd::Exits => Ok(0),
                    SessionEnd::Holds => std::future::pending().await,
                    SessionEnd::Breaks => Err(DevError::Runtime("session stream broke".into())),
                    SessionEnd::NeverStarts => Err(DevError::not_started(DevError::Runtime(
                        "session stream broke".into(),
                    ))),
                }
            })
        }

        fn inspect_container(&self, _id: &str) -> BoxFut<'_, ContainerInfo> {
            unused()
        }

        fn list_containers(&self, label_filters: &[String]) -> BoxFut<'_, Vec<ContainerInfo>> {
            let filters: Vec<(String, String)> = label_filters
                .iter()
                .map(|filter| {
                    let (key, value) = filter.split_once('=').unwrap_or((filter, ""));
                    (key.to_string(), value.to_string())
                })
                .collect();
            let containers = self.containers.clone();
            Box::pin(async move {
                Ok(containers
                    .into_iter()
                    .filter(|container| {
                        filters.iter().all(|(key, value)| {
                            container.labels.get(key).is_some_and(|got| got == value)
                        })
                    })
                    .collect())
            })
        }

        fn image_exists(&self, _image: &str) -> BoxFut<'_, bool> {
            unused()
        }

        fn inspect_image_metadata(&self, _image: &str) -> BoxFut<'_, ImageMetadata> {
            Box::pin(async { Ok(ImageMetadata::default()) })
        }

        fn exec_attached(
            &self,
            _id: &str,
            _cmd: &[String],
            _user: Option<&str>,
        ) -> BoxFut<'_, AttachedExec> {
            unused()
        }
    }

    /// A workspace with a `.devcontainer/devcontainer.json`, and a
    /// `secrets.json` beside it when one is given.
    fn workspace_with(secrets: Option<&str>) -> (TempDir, std::path::PathBuf) {
        let workspace = TempDir::new().unwrap();
        let devcontainer_dir = workspace.path().join(".devcontainer");
        std::fs::create_dir_all(&devcontainer_dir).unwrap();
        let config_path = devcontainer_dir.join("devcontainer.json");
        std::fs::write(&config_path, r#"{"image": "ubuntu:24.04"}"#).unwrap();
        if let Some(secrets) = secrets {
            std::fs::write(devcontainer_dir.join("secrets.json"), secrets).unwrap();
        }
        (workspace, config_path)
    }

    /// A workspace with the session pill turned on: `"cmux": {"status": true}`
    /// beside the fixture image `workspace_with` writes.
    fn workspace_with_pill_enabled() -> (TempDir, std::path::PathBuf) {
        let workspace = TempDir::new().unwrap();
        let devcontainer_dir = workspace.path().join(".devcontainer");
        std::fs::create_dir_all(&devcontainer_dir).unwrap();
        let config_path = devcontainer_dir.join("devcontainer.json");
        std::fs::write(
            &config_path,
            r#"{"image": "ubuntu:24.04", "cmux": {"status": true}}"#,
        )
        .unwrap();
        (workspace, config_path)
    }

    /// A registry holding only `provider`, with the plugin search path pointed
    /// at nothing so no `dev-secret-*` on the real `PATH` can answer.
    fn registry_with(workspace: &Path, provider: FakeProvider) -> ProviderRegistry {
        let mut registry =
            ProviderRegistry::empty(workspace, PluginPath::from_os_str(OsStr::new("")));
        registry.register(Box::new(provider));
        registry
    }

    const ONE_SECRET: &str =
        r#"{"version":1,"secrets":{"TOKEN":{"provider":"fake","ref":"token","resolve":"exec"}}}"#;
    const VALUE: &str = "hunter2-DO-NOT-INTERPOLATE";

    fn answers() -> FakeProvider {
        FakeProvider::answering(&[("TOKEN", VALUE)])
    }

    /// The point of the command: the shell the user lands in holds `exec` values
    /// fetched now, not whatever was baked in when the container was created.
    #[tokio::test]
    async fn a_session_carries_the_resolved_secrets_in_its_own_env() {
        let (workspace, config_path) = workspace_with(Some(ONE_SECRET));
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path);

        run_with_runtime(
            workspace.path(),
            &runtime,
            None,
            &registry_with(workspace.path(), answers()),
            &Cmux::recording().0,
            &DevHome::at(workspace.path().join("dev-home")),
        )
        .await
        .expect("dev shell should open a session");

        assert_eq!(
            runtime.sessions()[0].3,
            vec![("TOKEN".to_string(), VALUE.to_string())]
        );
    }

    /// The `-c` script is assembled with `format!`, so a value that reached it
    /// would be one more string to quote and would sit in the container's
    /// process table for the life of the session. Values travel as env instead.
    #[tokio::test]
    async fn no_secret_value_reaches_the_shell_script() {
        let (workspace, config_path) = workspace_with(Some(ONE_SECRET));
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path);

        run_with_runtime(
            workspace.path(),
            &runtime,
            None,
            &registry_with(workspace.path(), answers()),
            &Cmux::recording().0,
            &DevHome::at(workspace.path().join("dev-home")),
        )
        .await
        .expect("dev shell should open a session");

        let cmd = &runtime.sessions()[0].0;
        for word in cmd {
            assert!(!word.contains(VALUE), "{word}");
        }
        assert!(cmd[2].ends_with("exec '/bin/zsh' -l"));
    }

    #[tokio::test]
    async fn a_workspace_without_secrets_calls_no_provider() {
        let (workspace, config_path) = workspace_with(None);
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path);
        let provider = FakeProvider::recording();

        run_with_runtime(
            workspace.path(),
            &runtime,
            None,
            &registry_with(workspace.path(), provider.clone()),
            &Cmux::recording().0,
            &DevHome::at(workspace.path().join("dev-home")),
        )
        .await
        .expect("dev shell should open a session");

        assert!(runtime.sessions()[0].3.is_empty());
        assert_eq!(provider.calls(), 0);
    }

    /// A shell that silently lacks its secrets is worse than no shell.
    /// `optional: true` is the escape hatch, and the error names the key.
    #[tokio::test]
    async fn a_failed_secret_ends_the_session_before_it_starts() {
        let (workspace, config_path) = workspace_with(Some(ONE_SECRET));
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path);

        let err = run_with_runtime(
            workspace.path(),
            &runtime,
            None,
            &registry_with(workspace.path(), FakeProvider::failing_for("TOKEN")),
            &Cmux::recording().0,
            &DevHome::at(workspace.path().join("dev-home")),
        )
        .await
        .expect_err("a required secret that cannot resolve fails the command");

        assert!(err.to_string().contains("TOKEN"), "{err}");
        assert!(runtime.sessions().is_empty());
    }

    /// Legacy `createTime: false` means `exec`, so it is fetched for the session.
    #[tokio::test]
    async fn create_time_false_resolves_at_the_session() {
        let (workspace, config_path) = workspace_with(Some(
            r#"{"version":1,"secrets":{"TOKEN":{"provider":"fake","ref":"token","createTime":false}}}"#,
        ));
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path);

        run_with_runtime(
            workspace.path(),
            &runtime,
            None,
            &registry_with(workspace.path(), answers()),
            &Cmux::recording().0,
            &DevHome::at(workspace.path().join("dev-home")),
        )
        .await
        .expect("dev shell should open a session");

        assert_eq!(
            runtime.sessions()[0].3,
            vec![("TOKEN".to_string(), VALUE.to_string())]
        );
    }

    /// Nothing about an `exec` secret is remembered between sessions except the
    /// fallback's saved copy, which only serves when `op` fails. That is what
    /// makes a rotated one current in the next shell.
    #[tokio::test]
    async fn each_session_resolves_exec_secrets_again() {
        let (workspace, config_path) = workspace_with(Some(ONE_SECRET));
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path);
        let provider = answers();
        let registry = registry_with(workspace.path(), provider.clone());

        for _ in 0..2 {
            run_with_runtime(
                workspace.path(),
                &runtime,
                None,
                &registry,
                &Cmux::recording().0,
                &DevHome::at(workspace.path().join("dev-home")),
            )
            .await
            .expect("dev shell should open a session");
        }

        assert_eq!(provider.calls(), 2);
    }

    fn from_provider() -> FakeProvider {
        FakeProvider::answering(&[("TOKEN", "from-provider")])
    }

    async fn open_session(
        workspace: &Path,
        runtime: &ShellFakeRuntime,
        provider: &FakeProvider,
    ) -> anyhow::Result<i32> {
        run_with_runtime(
            workspace,
            runtime,
            None,
            &registry_with(workspace, provider.clone()),
            &Cmux::recording().0,
            &DevHome::at(workspace.join("dev-home")),
        )
        .await
    }

    #[tokio::test]
    async fn a_committed_config_session_follows_the_base_workspace_folder_and_user() {
        let (workspace, config_path) = workspace_with(None);
        let base = DevHome::at(workspace.path().join("dev-home")).base_config();
        std::fs::create_dir_all(base.parent().unwrap()).unwrap();
        std::fs::write(
            base,
            r#"{"workspaceFolder": "${localWorkspaceFolder}", "remoteUser": "vscode"}"#,
        )
        .unwrap();
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path);

        open_session(workspace.path(), &runtime, &FakeProvider::recording())
            .await
            .expect("dev shell should open a session");

        let folder = workspace.path().to_string_lossy().into_owned();
        let session = &runtime.sessions()[0];
        assert_eq!(session.2.as_deref(), Some(folder.as_str()));
        assert_eq!(session.1.as_deref(), Some("vscode"));
        assert!(
            session.0[2].contains(&format!("cd '{folder}'")),
            "{:?}",
            session.0
        );
    }

    #[tokio::test]
    async fn a_create_secret_is_neither_resolved_nor_read() {
        let (workspace, config_path) = workspace_with(Some(&secrets_json(&[("TOKEN", "create")])));
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path)
            .storing(&[("TOKEN", "x")]);
        let provider = from_provider();

        open_session(workspace.path(), &runtime, &provider)
            .await
            .expect("dev shell should open a session");

        assert_eq!(provider.calls(), 0);
        assert!(runtime.store_reads().is_empty());
        assert!(runtime.sessions()[0].3.is_empty());
    }

    #[tokio::test]
    async fn an_up_secret_is_read_from_the_store_not_resolved() {
        let (workspace, config_path) = workspace_with(Some(&secrets_json(&[("TOKEN", "up")])));
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path)
            .storing(&[("TOKEN", "from-store")]);
        let provider = from_provider();

        open_session(workspace.path(), &runtime, &provider)
            .await
            .expect("dev shell should open a session");

        assert_eq!(provider.calls(), 0);
        let reads = runtime.store_reads();
        assert_eq!(reads.len(), 1);
        assert_eq!(reads[0].1.as_deref(), Some("root"));
        assert!(reads[0].3.is_empty());
        assert_eq!(
            runtime.sessions()[0].3,
            vec![("TOKEN".to_string(), "from-store".to_string())]
        );
    }

    #[tokio::test]
    async fn an_exec_secret_is_resolved_for_this_session() {
        let (workspace, config_path) = workspace_with(Some(&secrets_json(&[("TOKEN", "exec")])));
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path)
            .storing(&[("TOKEN", "x")]);
        let provider = from_provider();

        open_session(workspace.path(), &runtime, &provider)
            .await
            .expect("dev shell should open a session");

        assert_eq!(provider.calls(), 1);
        assert!(runtime.store_reads().is_empty());
        assert_eq!(
            runtime.sessions()[0].3,
            vec![("TOKEN".to_string(), "from-provider".to_string())]
        );
    }

    #[tokio::test]
    async fn a_required_up_secret_missing_from_the_store_opens_no_session() {
        let (workspace, config_path) = workspace_with(Some(&secrets_json(&[("TOKEN", "up")])));
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path).storing(&[]);
        let provider = from_provider();

        let err = open_session(workspace.path(), &runtime, &provider)
            .await
            .expect_err("a required up secret that is not stored fails the session");

        let message = err.to_string();
        assert!(message.contains("TOKEN"), "{message}");
        assert!(message.contains("dev up"), "{message}");
        assert!(runtime.sessions().is_empty());
    }

    fn host() -> HostIdentity {
        HostIdentity {
            pid: 4131,
            start: "Tue Aug  5 08:56:01 2026".to_string(),
            tty: "ttys016".to_string(),
        }
    }

    /// A session that dies before it is recorded is a session nothing can
    /// collect, so the record is written before anything that can fail — the
    /// `cd` included.
    #[test]
    fn a_session_records_itself_before_it_can_fail() {
        let script = &session_command("/bin/zsh", "/workspaces/repo", &host())[2];
        let recorded = script.find("/tmp/.dev-session-").expect("marker written");
        let entered = script
            .find("cd '/workspaces/repo'")
            .expect("workdir entered");
        assert!(recorded < entered);
        assert!(script.ends_with("exec '/bin/zsh' -l"));
    }

    /// Registration prefixes the same script the workdir is interpolated into,
    /// so it must not become a way around the quoting.
    #[test]
    fn registration_does_not_loosen_the_workdir_quoting() {
        let script = &session_command("/bin/zsh", "/tmp; rm -rf /", &host())[2];
        assert!(script.contains("cd '/tmp; rm -rf /'"));
    }

    #[test]
    fn a_quoted_value_survives_the_guest_shell_as_one_word() {
        assert_eq!(single_quoted("/workspaces/repo"), "'/workspaces/repo'");
        assert_eq!(
            single_quoted("/workspaces/My Projects/repo"),
            "'/workspaces/My Projects/repo'"
        );
    }

    /// The shell script this builds is the only place a `workspaceFolder` or a
    /// `--shell` value reaches a command line, so metacharacters must arrive as
    /// text rather than as syntax.
    #[test]
    fn quoting_leaves_no_metacharacter_live() {
        for hostile in [
            "/tmp; rm -rf /",
            "/tmp && whoami",
            "/tmp`id`",
            "/tmp$(id)",
            "/tmp\nid",
            "/tmp|id",
        ] {
            let quoted = single_quoted(hostile);
            assert_eq!(quoted, format!("'{hostile}'"));
        }

        // A quote of its own is the one character single quotes cannot carry,
        // so the run is closed, the quote emitted literally, and the run
        // reopened — never leaving the quoted state.
        assert_eq!(single_quoted("/tmp/it's"), r"'/tmp/it'\''s'");
        assert_eq!(single_quoted("';id;'"), r"''\'';id;'\'''");
    }

    /// The runtime stays in both forms so it never vanishes and reappears as
    /// a second shell opens and closes; the count only shows once there is
    /// more than one to distinguish from a lone shell.
    #[test]
    fn pill_value_shows_a_count_only_above_one_shell() {
        assert_eq!(pill_value("myproject", "docker", 1), "myproject · docker");
        assert_eq!(
            pill_value("myproject", "docker", 3),
            "3 shells · myproject · docker"
        );
    }

    #[tokio::test]
    async fn a_worktree_shell_opens_in_its_folder_of_the_main_container() {
        let (main, config_path) = workspace_with(None);
        let root = main.path().canonicalize().unwrap();
        let git_dir = root.join(".git/worktrees/fix");
        let worktree = root.join(".worktrees/fix");
        link_worktree(&git_dir, &worktree, git_dir.to_str().unwrap());
        let runtime = ShellFakeRuntime::running_for(&root, &config_path);

        run_with_runtime(
            SessionWorkspace::find(&runtime, &worktree).await.unwrap(),
            &runtime,
            None,
            &registry_with(&root, FakeProvider::recording()),
            &Cmux::recording().0,
            &DevHome::at(root.join("dev-home")),
        )
        .await
        .expect("dev shell should open a session");

        let expected = format!(
            "/workspaces/{}/.worktrees/fix",
            workspace_folder_name(&root)
        );
        assert_eq!(runtime.sessions()[0].2.as_deref(), Some(expected.as_str()));
    }

    /// A config without the `cmux` key must cost nothing beyond what `dev
    /// shell` already does: no call into the handle, and no more session
    /// reads than the sweep's and the release's.
    #[tokio::test]
    async fn a_disabled_gate_makes_no_cmux_call_and_reads_no_extra_sessions() {
        let (workspace, config_path) = workspace_with(None);
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path);
        let (cmux, recorder) = Cmux::recording();

        run_with_runtime(
            workspace.path(),
            &runtime,
            None,
            &registry_with(workspace.path(), FakeProvider::recording()),
            &cmux,
            &DevHome::at(workspace.path().join("dev-home")),
        )
        .await
        .expect("dev shell should open a session");

        assert!(recorder.calls().is_empty());
        assert_eq!(runtime.session_execs().len(), 2);
    }

    /// With nothing else running, the pill appears on entry and disappears on
    /// exit through the guard's own `Drop` — `paint_session_pill` makes no
    /// explicit clear call itself.
    #[tokio::test]
    async fn one_shell_paints_on_entry_and_clears_on_exit() {
        let (workspace, config_path) = workspace_with_pill_enabled();
        let name = workspace_folder_name(workspace.path());
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path);
        let (cmux, recorder) = Cmux::recording();

        run_with_runtime(
            workspace.path(),
            &runtime,
            None,
            &registry_with(workspace.path(), FakeProvider::recording()),
            &cmux,
            &DevHome::at(workspace.path().join("dev-home")),
        )
        .await
        .expect("dev shell should open a session");

        assert_eq!(
            recorder.calls(),
            vec![
                vec![
                    "set-status".to_string(),
                    "dev_shell".to_string(),
                    format!("{name} · docker"),
                    "--icon".to_string(),
                    "terminal".to_string(),
                    "--color".to_string(),
                    "#3B82F6".to_string(),
                ],
                vec!["clear-status".to_string(), "dev_shell".to_string()],
            ]
        );
    }

    /// A live sibling shell, owned by `host_pid`.
    fn live_shell(host_pid: u32) -> (crate::session::SessionMarker, bool) {
        (
            crate::session::SessionMarker {
                container_pid: 720,
                container_sid: 720,
                host_pid,
                host_start: "-".to_string(),
                kind: crate::session::SessionKind::Shell,
                host_tty: "ttys001".to_string(),
            },
            true,
        )
    }

    /// The half of the invariant that costs a live shell its pill when it is
    /// broken: a read that failed says nothing about how many shells are
    /// open, so nothing may be painted from it.
    #[test]
    fn a_failed_read_paints_nothing() {
        assert!(matches!(
            session_pill_action(None, 4131, false, "myproject", "docker"),
            SessionPill::Leave
        ));
        assert!(matches!(
            session_pill_action(None, 4131, true, "myproject", "docker"),
            SessionPill::Leave
        ));
    }

    /// The other half: a read that succeeded and found no live shell is
    /// evidence of zero, and takes the pill down.
    #[test]
    fn a_read_that_found_no_shell_clears() {
        assert!(matches!(
            session_pill_action(Some(&[]), 4131, false, "myproject", "docker"),
            SessionPill::Clear
        ));
        assert!(matches!(
            session_pill_action(
                Some(&[live_shell(4131)]),
                4131,
                false,
                "myproject",
                "docker"
            ),
            SessionPill::Clear
        ));
    }

    #[test]
    fn a_read_that_found_shells_paints_their_count() {
        let entering = session_pill_action(Some(&[]), 4131, true, "myproject", "docker");
        assert!(matches!(entering, SessionPill::Show(value) if value == "myproject · docker"));

        let two = session_pill_action(Some(&[live_shell(5000)]), 4131, true, "myproject", "docker");
        assert!(
            matches!(two, SessionPill::Show(value) if value == "2 shells · myproject · docker")
        );
    }

    /// The exit read failing is not evidence that this was the last shell, so
    /// the pill stays up for the next read to correct. Were it cleared here,
    /// a sibling shell would lose its pill to this one's daemon hiccup.
    #[tokio::test]
    async fn a_failed_exit_read_leaves_the_pill_up() {
        let (workspace, config_path) = workspace_with_pill_enabled();
        let name = workspace_folder_name(workspace.path());
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path)
            .failing_machinery_after_the_session();
        let (cmux, recorder) = Cmux::recording();

        run_with_runtime(
            workspace.path(),
            &runtime,
            None,
            &registry_with(workspace.path(), FakeProvider::recording()),
            &cmux,
            &DevHome::at(workspace.path().join("dev-home")),
        )
        .await
        .expect("dev shell should open a session");

        assert_eq!(
            recorder.calls(),
            vec![vec![
                "set-status".to_string(),
                "dev_shell".to_string(),
                format!("{name} · docker"),
                "--icon".to_string(),
                "terminal".to_string(),
                "--color".to_string(),
                "#3B82F6".to_string(),
            ]]
        );
    }

    /// An entry read that failed paints nothing, so the guard is never armed;
    /// the exit read then finding no shell must still take the pill down. The
    /// exit decision is the session's last word on the key, and leaving it to
    /// the guard's `Drop` strands the pill of the shell that wrote it.
    #[tokio::test]
    async fn an_unpainted_entry_still_clears_when_the_exit_read_finds_no_shell() {
        let (workspace, config_path) = workspace_with_pill_enabled();
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path)
            .failing_machinery_before_the_session();
        let (cmux, recorder) = Cmux::recording();

        run_with_runtime(
            workspace.path(),
            &runtime,
            None,
            &registry_with(workspace.path(), FakeProvider::recording()),
            &cmux,
            &DevHome::at(workspace.path().join("dev-home")),
        )
        .await
        .expect("dev shell should open a session");

        assert_eq!(
            recorder.calls(),
            vec![vec!["clear-status".to_string(), "dev_shell".to_string()]]
        );
    }

    /// A sibling's marker keeps the pill counting rather than clearing it,
    /// which is what lets the first of two shells to exit fall back to the
    /// other's count instead of blanking the sidebar.
    #[tokio::test]
    async fn a_sibling_shell_keeps_the_pill_and_recounts_on_exit() {
        let (workspace, config_path) = workspace_with_pill_enabled();
        let name = workspace_folder_name(workspace.path());
        let ppid = std::os::unix::process::parent_id();
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path)
            .answering_machinery_with(&format!("720 720 {ppid} - shell ttys001"));
        let (cmux, recorder) = Cmux::recording();

        run_with_runtime(
            workspace.path(),
            &runtime,
            None,
            &registry_with(workspace.path(), FakeProvider::recording()),
            &cmux,
            &DevHome::at(workspace.path().join("dev-home")),
        )
        .await
        .expect("dev shell should open a session");

        assert_eq!(
            recorder.calls(),
            vec![
                vec![
                    "set-status".to_string(),
                    "dev_shell".to_string(),
                    format!("2 shells · {name} · docker"),
                    "--icon".to_string(),
                    "terminal".to_string(),
                    "--color".to_string(),
                    "#3B82F6".to_string(),
                ],
                vec![
                    "set-status".to_string(),
                    "dev_shell".to_string(),
                    format!("{name} · docker"),
                    "--icon".to_string(),
                    "terminal".to_string(),
                    "--color".to_string(),
                    "#3B82F6".to_string(),
                ],
            ]
        );
    }

    /// Runs `attend_session` against `runtime`, returning its result, the
    /// warnings it wrote and the virtual time it took.
    async fn attend(
        runtime: &ShellFakeRuntime,
        script: &[(std::time::Duration, i32)],
    ) -> (anyhow::Result<i32>, String, std::time::Duration) {
        let ctx = SessionPillContext::new(
            Path::new("/ws"),
            runtime,
            &runtime.containers[0],
            None,
            4131,
        );
        let mut warnings: Vec<u8> = Vec::new();
        let start = tokio::time::Instant::now();
        let result = bounded_by_twice_the_budget(attend_session(
            &ctx,
            &["sh".to_string()],
            "/ws",
            &[],
            ScriptedSignals::after(script),
            &mut warnings,
        ))
        .await;
        (
            result,
            String::from_utf8(warnings).unwrap(),
            start.elapsed(),
        )
    }

    fn fake_runtime() -> (TempDir, ShellFakeRuntime) {
        let (workspace, config_path) = workspace_with(None);
        let runtime = ShellFakeRuntime::running_for(workspace.path(), &config_path);
        (workspace, runtime)
    }

    #[tokio::test]
    async fn a_failed_release_after_the_session_is_warned_about() {
        let (_workspace, runtime) = fake_runtime();
        let runtime = runtime.failing_machinery_after_the_session();

        let (result, warnings, _) = attend(&runtime, &[]).await;

        assert_eq!(result.unwrap(), 0);
        assert!(
            warnings.starts_with("Warning: could not hang up"),
            "{warnings}"
        );
        assert!(warnings.contains("session read failed"), "{warnings}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_release_that_hangs_after_the_session_is_given_up_at_its_budget() {
        let (_workspace, runtime) = fake_runtime();
        let runtime = runtime.hanging_machinery_after_the_session();

        let (result, warnings, elapsed) = attend(&runtime, &[]).await;

        assert_eq!(result.unwrap(), 0);
        assert_eq!(elapsed, RELEASE_BUDGET);
        assert!(warnings.starts_with("Warning: gave up"), "{warnings}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_signal_releases_within_its_budget_and_ends_128_plus_the_signal() {
        const SIGNAL_AT: std::time::Duration = std::time::Duration::from_millis(10);
        let (_workspace, runtime) = fake_runtime();
        let runtime = runtime
            .holding_the_session()
            .hanging_machinery_after_the_session();

        let (result, warnings, elapsed) = attend(&runtime, &[(SIGNAL_AT, libc::SIGHUP)]).await;

        assert_eq!(result.unwrap(), 128 + libc::SIGHUP);
        assert_eq!(elapsed, SIGNAL_AT + RELEASE_BUDGET);
        assert!(warnings.starts_with("Warning: gave up"), "{warnings}");
    }

    #[tokio::test]
    async fn a_session_that_errors_is_released_before_the_error_is_returned() {
        let (_workspace, runtime) = fake_runtime();
        let runtime = runtime.failing_the_session();

        let (result, _, _) = attend(&runtime, &[]).await;

        let error = result.expect_err("the session error is returned");
        assert!(
            error.to_string().contains("session stream broke"),
            "{error}"
        );
        assert_eq!(runtime.session_execs().len(), 1);
    }

    #[tokio::test]
    async fn a_session_that_never_started_is_not_released() {
        let (_workspace, runtime) = fake_runtime();
        let runtime = runtime.refusing_the_session();

        let (result, _, _) = attend(&runtime, &[]).await;

        let error = result.expect_err("the session error is returned");
        assert!(
            error.to_string().contains("session stream broke"),
            "{error}"
        );
        assert_eq!(runtime.session_execs().len(), 0);
    }
}
