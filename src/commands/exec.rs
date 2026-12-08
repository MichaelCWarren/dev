use std::path::Path;

use crate::commands::shell::resolve_workdir;
use crate::devcontainer::compose::load_workspace_config_or_warn;
use crate::devcontainer::config::DevcontainerConfig;
use crate::devcontainer::secrets::up_store::read_up_store;
use crate::devcontainer::secrets::validate::validate_secrets_for_config;
use crate::devcontainer::secrets::{
    ProviderRegistry, ResolveTime, SecretRef, SecretValue, ValidatedSecrets,
};
use crate::error::DevError;
use crate::runtime::{
    ContainerInfo, ContainerRuntime, ExecResult, PipedStdio, detect_runtime,
    find_running_container, resolve_remote_user,
};
use crate::session::{self, SessionKind};
use crate::util::naming::workspace_hash;
use crate::util::paths::DevHome;

/// What `dev exec` was asked to do beyond the command itself.
#[derive(Clone, Copy)]
pub struct ExecOptions<'a> {
    pub user: Option<&'a str>,
    pub interactive: bool,
    pub tty: bool,
}

/// The calling process's end of a `dev exec`.
pub(crate) struct CallerIo {
    stdio: PipedStdio,
    /// Whether stdin is a terminal `-t` can hand over to the command.
    stdin_is_terminal: bool,
}

impl CallerIo {
    fn process() -> Self {
        Self {
            stdio: PipedStdio::process(),
            stdin_is_terminal: std::io::IsTerminal::is_terminal(&std::io::stdin()),
        }
    }
}

/// The status `dev exec` exits with when `dev` itself fails, following
/// `docker exec`, so it can be told apart from the command's own status.
const DEV_FAILURE_STATUS: i32 = 125;

pub async fn run(
    workspace: &Path,
    runtime_override: Option<&str>,
    options: ExecOptions<'_>,
    cmd: &[String],
) -> i32 {
    let result = async {
        let runtime = detect_runtime(runtime_override).await?;
        let registry = ProviderRegistry::with_builtins(workspace);
        run_with_runtime(
            workspace,
            runtime.as_ref(),
            options,
            cmd,
            &registry,
            &DevHome::current(),
            CallerIo::process(),
        )
        .await
    }
    .await;
    exit_status(result)
}

/// A TTY needs stdin forwarded and a terminal to take it from. Checked before
/// anything runs so a refused request leaves no session behind.
fn check_tty_request(options: &ExecOptions<'_>, stdin_is_terminal: bool) -> anyhow::Result<()> {
    if options.tty && !options.interactive {
        anyhow::bail!("`-t` requires `-i`: use `dev exec -it -- <cmd>`");
    }
    if options.tty && !stdin_is_terminal {
        anyhow::bail!("the input device is not a TTY");
    }
    Ok(())
}

fn exit_status(result: anyhow::Result<i32>) -> i32 {
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("Error: {e:?}");
            DEV_FAILURE_STATUS
        }
    }
}

pub(crate) async fn run_with_runtime(
    workspace: &Path,
    runtime: &dyn crate::runtime::ContainerRuntime,
    options: ExecOptions<'_>,
    cmd: &[String],
    registry: &ProviderRegistry,
    dev_home: &DevHome,
    caller: CallerIo,
) -> anyhow::Result<i32> {
    check_tty_request(&options, caller.stdin_is_terminal)?;
    let container = find_running_container(runtime, workspace)
        .await?
        .ok_or_else(|| {
            anyhow::anyhow!("No running container found for this workspace. Run `dev up` first.")
        })?;

    let setup = prepare_session(
        runtime,
        &container,
        options.user,
        workspace,
        registry,
        dev_home,
    )
    .await?;
    let user = setup.user.as_deref();

    let probe = sweep_and_probe_shell(runtime, &container.id, user).await;
    let io = ExecIo::chosen(&options, caller.stdio);

    let host = session::host_identity().await;
    let target = ExecTarget {
        runtime,
        container_id: &container.id,
        user,
        workdir: &setup.workdir,
        host: &host,
        secrets: &setup.secrets,
    };
    let signals = ExitSignals::watch()?;
    match attend_command(&target, cmd, probe, io, signals).await? {
        Outcome::Finished(code) => Ok(code),
        // Nothing of the command's own to report, only the signal this process took.
        Outcome::Signalled(signal) => Ok(128 + signal),
        Outcome::OutputClosed => Ok(128 + libc::SIGPIPE),
    }
}

/// Who a `dev exec` runs as, where, and with which secrets.
struct SessionSetup {
    user: Option<String>,
    workdir: String,
    secrets: Vec<(String, SecretValue)>,
}

async fn prepare_session(
    runtime: &dyn ContainerRuntime,
    container: &ContainerInfo,
    explicit_user: Option<&str>,
    workspace: &Path,
    registry: &ProviderRegistry,
    dev_home: &DevHome,
) -> anyhow::Result<SessionSetup> {
    let (config_path, config) =
        load_workspace_config_or_warn(dev_home, workspace, runtime.runtime_name()).unzip();
    let user = resolve_user(runtime, &container.image, explicit_user, config.as_ref()).await?;
    let workdir = resolve_workdir(config.as_ref(), workspace, user.as_deref())?;

    // Before the sweep, so a bad reference leaves the container exactly as it
    // was found, and after the container lookup, so a workspace with nothing
    // running never costs a provider prompt.
    let secrets = session_secrets(
        runtime,
        &container.id,
        config_path.as_deref(),
        config.as_ref(),
        workspace,
        registry,
        dev_home,
    )
    .await?;
    Ok(SessionSetup {
        user,
        workdir,
        secrets,
    })
}

/// An explicit `--user` wins, then `remoteUser` from config or image metadata.
async fn resolve_user(
    runtime: &dyn ContainerRuntime,
    image: &str,
    explicit_user: Option<&str>,
    config: Option<&DevcontainerConfig>,
) -> Result<Option<String>, DevError> {
    match explicit_user {
        Some(user) => Ok(Some(user.to_string())),
        None => {
            let config_user = config.and_then(|config| config.remote_user.as_deref());
            resolve_remote_user(runtime, image, config_user).await
        }
    }
}

/// Whether the container has a `/bin/sh` to record a session with.
#[derive(Clone, Copy)]
enum ShellProbe {
    Present,
    Missing,
}

/// Collect orphaned sessions, and learn from the same exec whether the image
/// has a shell.
///
/// Done here as well as in `dev shell`, so a container is tidied by whichever
/// command reaches it first. The cost is one round trip when there is nothing
/// to collect. The sweep is a `/bin/sh` exec, so its reply answers the shell
/// question without a further exec.
async fn sweep_and_probe_shell(
    runtime: &dyn ContainerRuntime,
    container_id: &str,
    user: Option<&str>,
) -> ShellProbe {
    let reaped = match session::read_marker_reply(runtime, container_id, user).await {
        Err(e) if runtime.exec_reports_missing_command(&e) => return ShellProbe::Missing,
        Ok(reply) if reports_missing_shell(&reply) => return ShellProbe::Missing,
        Err(e) => Err(e),
        Ok(reply) => {
            let markers = session::parse_markers(&reply.stdout);
            session::reap_orphans(runtime, container_id, user, markers).await
        }
    };
    session::report_sweep(reaped);
    ShellProbe::Present
}

/// The secrets one exec, shell or ssh session carries, by when they resolve.
///
/// `exec` values go through their providers every time, so a rotated secret
/// reaches the next command without a recreate. `up` values are read from the
/// in-container store the latest `dev up` wrote, with no provider call.
/// `create` values are already in the container env and are not touched.
/// Values live for the length of this command and are dropped.
pub(crate) async fn session_secrets(
    runtime: &dyn ContainerRuntime,
    container_id: &str,
    config_path: Option<&Path>,
    config: Option<&DevcontainerConfig>,
    workspace: &Path,
    registry: &ProviderRegistry,
    dev_home: &DevHome,
) -> Result<Vec<(String, SecretValue)>, DevError> {
    let (Some(config_path), Some(config)) = (config_path, config) else {
        return Ok(Vec::new());
    };
    let secrets = validate_secrets_for_config(
        dev_home,
        config_path,
        &config.declared_variable_context(workspace),
        config.is_compose(),
        registry,
    )?;
    // The store is checked first so a missing `up` key costs no provider prompt.
    let store_key = workspace_hash(workspace);
    let up = read_up_values(runtime, container_id, &store_key, &secrets).await?;
    crate::commands::print_warnings(&mut std::io::stderr(), up.warning);
    let mut values = up.values;
    values.extend(resolve_exec_values(registry, &secrets).await?);
    Ok(values)
}

/// The `up` values a session read, and the warning it owes the user, if any.
struct UpValues {
    values: Vec<(String, SecretValue)>,
    warning: Option<String>,
}

/// A store that cannot be read at all only fails the command when a required
/// key was wanted from it; optional keys are left out with a warning for the
/// caller to print.
async fn read_up_values(
    runtime: &dyn ContainerRuntime,
    container_id: &str,
    store_key: &str,
    secrets: &ValidatedSecrets,
) -> Result<UpValues, DevError> {
    let keys: Vec<String> = secrets
        .entries_at(ResolveTime::Up)
        .map(|r| r.key().to_string())
        .collect();
    let read = match read_up_store(runtime, container_id, store_key, &keys).await {
        Ok(read) => read,
        Err(e) if secrets.entries_at(ResolveTime::Up).all(|r| r.optional()) => {
            return Ok(UpValues {
                values: Vec::new(),
                warning: Some(unreadable_store_warning(&keys, &e)),
            });
        }
        Err(e) => return Err(e),
    };
    let required_missing: Vec<&str> = secrets
        .entries_at(ResolveTime::Up)
        .filter(|r| !r.optional() && read.missing.iter().any(|m| m == r.key()))
        .map(|r| r.key())
        .collect();
    if !required_missing.is_empty() {
        return Err(DevError::UpSecretsNotStored(format!(
            "secret(s) {} resolve at `dev up` but are not stored in this container; \
             run `dev up` to store them",
            required_missing.join(", ")
        )));
    }
    Ok(UpValues {
        values: read.found,
        warning: None,
    })
}

fn unreadable_store_warning(keys: &[String], error: &DevError) -> String {
    format!(
        "Warning: could not read the `up` secret store, so optional secret(s) {} are left out: {error}",
        keys.join(", ")
    )
}

async fn resolve_exec_values(
    registry: &ProviderRegistry,
    secrets: &ValidatedSecrets,
) -> Result<Vec<(String, SecretValue)>, DevError> {
    let entries: Vec<SecretRef> = secrets.entries_at(ResolveTime::Exec).cloned().collect();
    registry.resolve_all(&entries).await
}

/// How a `dev exec` ended, short of `dev` failing; see [`attend_command`].
#[derive(Debug, PartialEq)]
enum Outcome {
    /// The command ran and reported a status of its own.
    Finished(i32),
    /// This process was told to go away first, carrying the signal.
    Signalled(i32),
    /// Whatever reads this process's stdout went away.
    OutputClosed,
}

/// How a `dev exec` command talks to the caller.
enum ExecIo {
    /// Separate byte streams; stdin only with `-i`.
    Piped(PipedStdio),
    /// The caller's terminal, with keystrokes forwarded untouched.
    RawTty,
}

impl ExecIo {
    fn chosen(options: &ExecOptions<'_>, stdio: PipedStdio) -> Self {
        if options.tty {
            return Self::RawTty;
        }
        if options.interactive {
            return Self::Piped(stdio);
        }
        Self::Piped(PipedStdio {
            stdin: None,
            ..stdio
        })
    }

    /// With no session to hang up, the runtime is asked to kill the command
    /// when its output can no longer be relayed.
    fn unrecorded(self) -> Self {
        match self {
            Self::Piped(stdio) => Self::Piped(PipedStdio {
                kill_on_output_failure: true,
                ..stdio
            }),
            Self::RawTty => Self::RawTty,
        }
    }
}

/// Where and as whom a `dev exec` runs.
#[derive(Clone, Copy)]
struct ExecTarget<'a> {
    runtime: &'a dyn ContainerRuntime,
    container_id: &'a str,
    user: Option<&'a str>,
    workdir: &'a str,
    host: &'a session::HostIdentity,
    secrets: &'a [(String, SecretValue)],
}

/// Run the command, and end it if this process is told to go away first.
///
/// A `dev exec` that is interrupted — the common way a long one ends, since
/// unlike `dev shell` there is no raw terminal to swallow Ctrl-C — leaves the
/// container running it with nothing attached: the daemon keeps the exec alive
/// whether or not a client is reading. So the command is recorded, and hung up
/// explicitly when this process is the one that stops.
///
/// A run ends in exactly one way:
/// - the command exited: its status;
/// - this process received signal N: its own sessions are released, then 128+N;
/// - whatever reads this process's stdout went away, known only from a failed
///   write to that stdout ([`DevError::HostOutputClosed`]): its own sessions are
///   released, then 141 and no error line, as SIGPIPE ends a local command;
/// - `dev` itself failed: its own sessions are released, since the command may
///   have started, then 125, with the error printed.
///
/// A failed write into the container or to stderr is never the third case.
/// Every release is bounded by [`session::RELEASE_BUDGET`]. No runtime stops
/// a recorded command itself. Without a shell (`ShellProbe::Missing`) nothing
/// was recorded, so no release is attempted, and the command keeps running in
/// the container unless the runtime kills it (Apple's piped exec does).
async fn attend_command(
    target: &ExecTarget<'_>,
    cmd: &[String],
    probe: ShellProbe,
    io: ExecIo,
    signals: impl SignalSource,
) -> Result<Outcome, DevError> {
    let running = run_command_once(target, cmd, probe, io);
    match until_signalled(running, signals, target, probe).await {
        Ok(Ok(code)) => Ok(Outcome::Finished(code)),
        Ok(Err(failed)) => {
            release_own_sessions(target, probe).await;
            match failed {
                DevError::HostOutputClosed(_) => Ok(Outcome::OutputClosed),
                failed => Err(failed),
            }
        }
        Err(signal) => Ok(Outcome::Signalled(signal)),
    }
}

/// A run without a shell recorded no session, and a release would only fail
/// on the missing `/bin/sh` reading the markers.
async fn release_own_sessions(target: &ExecTarget<'_>, probe: ShellProbe) {
    if let ShellProbe::Missing = probe {
        return;
    }
    let (runtime, container_id, user) = (target.runtime, target.container_id, target.user);
    session::release_own_sessions_bounded(runtime, container_id, user, target.host.pid).await;
}

/// Where the exit signals a command watches for come from.
pub(crate) trait SignalSource {
    /// The number of the next signal to arrive. Dropping the future before it
    /// resolves loses no signal.
    fn next(&mut self) -> impl std::future::Future<Output = i32> + Send;
}

/// Signals that arrive at fixed instants. A `next` dropped before its
/// instant keeps the signal for the following call, as tokio's own signal
/// streams do.
#[cfg(test)]
pub(crate) struct ScriptedSignals(std::collections::VecDeque<(tokio::time::Instant, i32)>);

#[cfg(test)]
impl ScriptedSignals {
    pub(crate) fn after(script: &[(std::time::Duration, i32)]) -> Self {
        let start = tokio::time::Instant::now();
        Self(script.iter().map(|&(at, sig)| (start + at, sig)).collect())
    }
}

#[cfg(test)]
impl SignalSource for ScriptedSignals {
    async fn next(&mut self) -> i32 {
        let Some(&(at, signal)) = self.0.front() else {
            return std::future::pending().await;
        };
        tokio::time::sleep_until(at).await;
        self.0.pop_front();
        signal
    }
}

/// SIGINT, SIGTERM and SIGHUP, caught from the moment this is made. Tokio
/// keeps a handler installed for the rest of the process once there is one,
/// so a signal that lands before anything waits on these is held, not fatal.
pub(crate) struct ExitSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    hangup: tokio::signal::unix::Signal,
}

impl ExitSignals {
    pub(crate) fn watch() -> anyhow::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        let watch = |kind: SignalKind, name: &str| {
            signal(kind).map_err(|e| anyhow::anyhow!("watch {name}: {e}"))
        };
        Ok(Self {
            interrupt: watch(SignalKind::interrupt(), "SIGINT")?,
            terminate: watch(SignalKind::terminate(), "SIGTERM")?,
            hangup: watch(SignalKind::hangup(), "SIGHUP")?,
        })
    }
}

impl SignalSource for ExitSignals {
    async fn next(&mut self) -> i32 {
        tokio::select! {
            _ = self.interrupt.recv() => libc::SIGINT,
            _ = self.terminate.recv() => libc::SIGTERM,
            _ = self.hangup.recv() => libc::SIGHUP,
        }
    }
}

/// Run `work`, giving it up for the signal number if this process is told to
/// go away first. On a signal, `work` is dropped and then the sessions this
/// process recorded in the container are hung up, since the daemon would
/// otherwise keep them running with nothing attached.
async fn until_signalled<F: std::future::Future>(
    work: F,
    mut signals: impl SignalSource,
    target: &ExecTarget<'_>,
    probe: ShellProbe,
) -> Result<F::Output, i32> {
    let mut work = Box::pin(work);
    let signalled = tokio::select! {
        output = &mut work => return Ok(output),
        signal = signals.next() => signal,
    };
    drop(work);
    release_own_sessions(target, probe).await;
    Err(signalled)
}

/// Run the command so that it can be found again, or plainly when the probe
/// found no shell to record it with.
///
/// Nothing is ever re-run. The stdin of a failed attempt may already be
/// consumed, so a recorded run that fails as a missing shell after the probe
/// saw one is an error, not a reason to run the bare command.
///
/// Output is not captured on a TTY, so a missing `/bin/sh` that a runtime
/// reports there as status 127, with the daemon's message printed on the
/// terminal, cannot be recognized and passes through as the command's own
/// status.
async fn run_command_once(
    target: &ExecTarget<'_>,
    cmd: &[String],
    probe: ShellProbe,
    io: ExecIo,
) -> Result<i32, DevError> {
    let ExecTarget {
        runtime,
        container_id,
        user,
        workdir,
        host,
        secrets,
    } = *target;
    let (argv, io) = match probe {
        ShellProbe::Missing => (cmd.to_vec(), io.unrecorded()),
        ShellProbe::Present => (
            session::registered_command(cmd, SessionKind::Exec, host),
            io,
        ),
    };
    let workdir = Some(workdir);
    let result = match io {
        ExecIo::Piped(stdio) => {
            runtime
                .exec_piped(container_id, &argv, user, workdir, secrets, stdio)
                .await
        }
        ExecIo::RawTty => {
            runtime
                .exec_interactive_raw(container_id, &argv, user, workdir, secrets)
                .await
        }
    };
    match probe {
        ShellProbe::Present => refuse_missing_shell(runtime, result),
        ShellProbe::Missing => result,
    }
}

/// Turns a recorded run's missing-command failure into an error naming `/bin/sh`.
fn refuse_missing_shell(
    runtime: &dyn ContainerRuntime,
    result: Result<i32, DevError>,
) -> Result<i32, DevError> {
    match result {
        Err(e) if runtime.exec_reports_missing_command(&e) => Err(DevError::Runtime(format!(
            "the container has no /bin/sh to record the session with; nothing ran: {e}"
        ))),
        other => other,
    }
}

/// Whether the sweep's reply means the image has no `/bin/sh`.
///
/// A wrong answer means an unrecorded run or a 125, never a second run. It
/// answers yes only when three things agree: the status a runtime uses for a
/// command it could not start, a message that is the *runtime* announcing that
/// failure rather than a shell reporting anything, and that message being the
/// whole of the output — a command that ran would have said something of its
/// own first.
///
/// The message arrives on stdout, not stderr: the daemon writes it into the
/// exec's output stream rather than answering the API call with it, so which
/// stream it lands on says nothing about what it means.
///
/// A command the user misspelled looks nothing like this — the shell starts,
/// and reports the miss itself, naming the command it was given.
fn reports_missing_shell(result: &ExecResult) -> bool {
    if result.exit_code != 127 {
        return false;
    }
    let output = format!("{}{}", result.stdout, result.stderr);
    let output = output.trim_start();
    [
        "OCI runtime exec failed",
        "exec failed",
        "unable to start container process",
    ]
    .iter()
    .any(|announcement| output.starts_with(announcement))
        && output.contains("/bin/sh")
}

#[cfg(test)]
mod tests {
    use super::{
        CallerIo, ExecIo, ExecOptions, ExecTarget, Outcome, ScriptedSignals, ShellProbe,
        attend_command, exit_status, run_with_runtime,
    };
    use crate::devcontainer::VariableContext;
    use crate::devcontainer::secrets::provider::{FakeProvider, PluginPath, ProviderRegistry};
    use crate::devcontainer::secrets::up_store::{FakeUpStore, up_store_key};
    use crate::devcontainer::secrets::validate::with_base;
    use crate::devcontainer::secrets::{SecretValue, expose, secrets_json};
    use crate::error::DevError;
    use crate::runtime::fake_daemon::{capture, read_captured};
    use crate::runtime::piped::write_host_stdout;
    use crate::runtime::{
        AttachedExec, BoxFut, ContainerConfig, ContainerInfo, ContainerRuntime, ContainerState,
        ExecResult, ImageMetadata, PipedStdio,
    };
    use crate::util::paths::DevHome;
    use crate::util::workspace_labels;
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::sync::Notify;

    const PLAIN: ExecOptions<'static> = ExecOptions {
        user: None,
        interactive: false,
        tty: false,
    };

    fn unused<T>() -> BoxFut<'static, T> {
        Box::pin(async { Err(DevError::Runtime("unused fake runtime method".into())) })
    }

    type ExecCall = (
        Vec<String>,
        Option<String>,
        Option<String>,
        Vec<(String, String)>,
    );

    struct ExecFakeRuntime {
        containers: Vec<ContainerInfo>,
        execs: Arc<Mutex<Vec<ExecCall>>>,
        /// Stands in for an image with no `/bin/sh`.
        without_a_shell: bool,
        /// Which of the two shapes that takes: an API error, or an accepted
        /// exec reporting the start failure as status 127.
        shell_missing_as_status: bool,
        store: FakeUpStore,
        /// What the user's command, run through `exec_piped`, was asked to do.
        piped: Arc<Mutex<Vec<ExecCall>>>,
        /// What the command read from stdin, or `None` when it was given none.
        stdin_seen: Arc<Mutex<Option<Vec<u8>>>>,
        printing: (Vec<u8>, Vec<u8>, i32),
        /// The sweep finds a shell, but the recorded run does not.
        shell_lost_before_the_run: bool,
        refuses_the_exec: bool,
        holds_until: Option<Arc<Notify>>,
        /// What the user's command, run through `exec_interactive_raw`, was asked to do.
        raw_ttys: Arc<Mutex<Vec<ExecCall>>>,
        /// The marker a recorded run leaves, answered to every marker read once
        /// the command has been run.
        recorded_marker: Option<String>,
        /// A marker read after the command has run is never answered.
        release_never_answers: bool,
        /// What the user's command, run through `exec_interactive_raw`, fails with.
        raw_failure: Option<fn() -> DevError>,
        /// How many marker reads came after the command had run, as a release's do.
        releases_tried: Arc<Mutex<usize>>,
        /// Whether each piped run asked to be killed once its output failed.
        kill_on_output_failure: Arc<Mutex<Vec<bool>>>,
    }

    impl ExecFakeRuntime {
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
                }],
                execs: Arc::new(Mutex::new(Vec::new())),
                without_a_shell: false,
                shell_missing_as_status: false,
                store: FakeUpStore::default(),
                piped: Arc::new(Mutex::new(Vec::new())),
                stdin_seen: Arc::new(Mutex::new(None)),
                printing: (Vec::new(), Vec::new(), 0),
                shell_lost_before_the_run: false,
                refuses_the_exec: false,
                holds_until: None,
                raw_ttys: Arc::new(Mutex::new(Vec::new())),
                recorded_marker: None,
                release_never_answers: false,
                raw_failure: None,
                releases_tried: Arc::new(Mutex::new(0)),
                kill_on_output_failure: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn tried_a_release(&self) -> bool {
            *self.releases_tried.lock().unwrap() > 0
        }

        fn kill_on_output_failure_asked(&self) -> Vec<bool> {
            self.kill_on_output_failure.lock().unwrap().clone()
        }

        /// The daemon stops answering once the command has run, so a release
        /// waits for a reply that never comes.
        fn never_answering_a_release(mut self) -> Self {
            self.release_never_answers = true;
            self
        }

        fn failing_the_tty_with(mut self, failure: fn() -> DevError) -> Self {
            self.raw_failure = Some(failure);
            self
        }

        /// Whether `cmd` reads the session markers after the user's command
        /// has run, as a release does.
        fn reads_markers_after_the_run(&self, cmd: &[String]) -> bool {
            let marker_read = crate::session::is_session_machinery(cmd)
                && cmd
                    .get(2)
                    .is_some_and(|script| script.starts_with("for f in"));
            let has_run = !self.piped.lock().unwrap().is_empty() || !self.raw_ttys().is_empty();
            marker_read && has_run
        }

        /// How the container answers one of `dev`'s own execs.
        fn bookkeeping_reply(&self, cmd: &[String]) -> Result<ExecResult, DevError> {
            let no_shell = self.without_a_shell && cmd.first().is_some_and(|arg| arg == "/bin/sh");
            match (no_shell, self.shell_missing_as_status) {
                // The daemon declining the exec outright.
                (true, false) => Err(DevError::Runtime(
                    r#"exec: "/bin/sh": no such file or directory"#.into(),
                )),
                // The daemon accepting it and reporting the start failure
                // as a status, which is what Docker Desktop does in
                // practice — verbatim, down to the wording and the stream
                // it arrives on, which is stdout rather than stderr.
                (true, true) => Ok(ExecResult {
                    exit_code: 127,
                    stdout: "OCI runtime exec failed: exec failed: unable to start \
                             container process: exec: \"/bin/sh\": stat /bin/sh: no such \
                             file or directory"
                        .to_string(),
                    stderr: String::new(),
                }),
                _ => Ok(ExecResult {
                    exit_code: 0,
                    stdout: self.markers_for(cmd),
                    stderr: String::new(),
                }),
            }
        }

        /// The session `recording_its_session` left, to a marker read once
        /// the command has run.
        fn markers_for(&self, cmd: &[String]) -> String {
            match &self.recorded_marker {
                Some(marker) if self.reads_markers_after_the_run(cmd) => marker.clone(),
                _ => String::new(),
            }
        }

        /// The command's run records a session belonging to this process, so
        /// a release has something to hang up.
        fn recording_its_session(mut self) -> Self {
            self.recorded_marker = Some(format!(
                "720 720 {} start exec ttys001\n",
                std::process::id()
            ));
            self
        }

        /// Whether a kill was sent for the session `recording_its_session` left.
        fn hung_up_the_recorded_session(&self) -> bool {
            self.session_execs()
                .iter()
                .any(|(cmd, ..)| cmd.iter().any(|word| word == "s:720:720"))
        }

        fn without_a_container(workspace: &Path, config_path: &Path) -> Self {
            let mut runtime = Self::running_for(workspace, config_path);
            runtime.containers.clear();
            runtime
        }

        fn printing(mut self, stdout: &[u8], stderr: &[u8], exit: i32) -> Self {
            self.printing = (stdout.to_vec(), stderr.to_vec(), exit);
            self
        }

        fn losing_its_shell_before_the_run(mut self) -> Self {
            self.shell_lost_before_the_run = true;
            self
        }

        fn refusing_the_exec(mut self) -> Self {
            self.refuses_the_exec = true;
            self
        }

        fn holding_until(mut self, release: Arc<Notify>) -> Self {
            self.holds_until = Some(release);
            self
        }

        fn raw_ttys(&self) -> Vec<ExecCall> {
            self.raw_ttys.lock().unwrap().clone()
        }

        fn stdin_seen(&self) -> Option<Vec<u8>> {
            self.stdin_seen.lock().unwrap().clone()
        }

        fn storing(mut self, pairs: &[(&str, &str)]) -> Self {
            self.store = FakeUpStore::storing(pairs);
            self
        }

        fn with_an_unreadable_store(mut self) -> Self {
            self.store = FakeUpStore::unreadable();
            self
        }

        fn without_a_shell(mut self) -> Self {
            self.without_a_shell = true;
            self
        }

        fn reporting_that_as_a_status(mut self) -> Self {
            self.shell_missing_as_status = true;
            self
        }

        /// The commands somebody asked for, which reach `exec_piped`; `dev`'s
        /// own bookkeeping goes through the buffered `exec`.
        fn piped_commands(&self) -> Vec<ExecCall> {
            self.piped.lock().unwrap().clone()
        }

        /// Reads of the in-container up store, which are not the user's command.
        fn store_reads(&self) -> Vec<ExecCall> {
            FakeUpStore::reads(&self.execs.lock().unwrap(), |call| &call.0)
        }

        /// `dev`'s own bookkeeping execs, which must carry no secret.
        fn session_execs(&self) -> Vec<ExecCall> {
            self.execs
                .lock()
                .unwrap()
                .iter()
                .filter(|(cmd, ..)| crate::session::is_session_machinery(cmd))
                .cloned()
                .collect()
        }

        /// Whether this container was swept for orphaned sessions.
        fn was_swept(&self) -> bool {
            self.execs
                .lock()
                .unwrap()
                .iter()
                .any(|(cmd, ..)| crate::session::is_session_machinery(cmd))
        }
    }

    impl ContainerRuntime for ExecFakeRuntime {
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
            if self.reads_markers_after_the_run(cmd) {
                *self.releases_tried.lock().unwrap() += 1;
            }
            if let Some(reply) = self.store.answer(cmd) {
                return Box::pin(async move { Ok(reply) });
            }
            if self.release_never_answers && self.reads_markers_after_the_run(cmd) {
                return Box::pin(std::future::pending());
            }
            let reply = self.bookkeeping_reply(cmd);
            Box::pin(async move { reply })
        }

        fn exec_reports_missing_command(&self, error: &DevError) -> bool {
            matches!(error, DevError::Runtime(message) if message.contains("no such file"))
        }

        fn exec_piped(
            &self,
            _id: &str,
            cmd: &[String],
            user: Option<&str>,
            workdir: Option<&str>,
            env: &[(String, SecretValue)],
            mut stdio: PipedStdio,
        ) -> BoxFut<'_, i32> {
            self.piped.lock().unwrap().push((
                cmd.to_vec(),
                user.map(str::to_string),
                workdir.map(str::to_string),
                expose(env),
            ));
            self.kill_on_output_failure
                .lock()
                .unwrap()
                .push(stdio.kill_on_output_failure);
            let no_shell = (self.without_a_shell || self.shell_lost_before_the_run)
                && cmd.first().is_some_and(|arg| arg == "/bin/sh");
            let refuses = self.refuses_the_exec;
            let (out, err, exit) = self.printing.clone();
            let stdin_seen = self.stdin_seen.clone();
            let holds_until = self.holds_until.clone();
            Box::pin(async move {
                if no_shell {
                    return Err(DevError::Runtime(
                        r#"exec: "/bin/sh": no such file or directory"#.into(),
                    ));
                }
                if refuses {
                    return Err(DevError::Runtime("exec refused".into()));
                }
                if let Some(mut stdin) = stdio.stdin {
                    let mut input = Vec::new();
                    stdin.read_to_end(&mut input).await.unwrap();
                    *stdin_seen.lock().unwrap() = Some(input);
                }
                // A failed stdout write ends the relay and a failed stderr
                // write does not, as in docker's demux.
                write_host_stdout(&mut stdio.stdout, &out).await?;
                let _ = stdio.stderr.write_all(&err).await;
                let _ = stdio.stderr.flush().await;
                if let Some(release) = holds_until {
                    release.notified().await;
                }
                Ok(exit)
            })
        }

        fn exec_interactive(
            &self,
            _id: &str,
            _cmd: &[String],
            _user: Option<&str>,
            _workdir: Option<&str>,
            _env: &[(String, SecretValue)],
        ) -> BoxFut<'_, i32> {
            unused()
        }

        fn exec_interactive_raw(
            &self,
            _id: &str,
            cmd: &[String],
            user: Option<&str>,
            workdir: Option<&str>,
            env: &[(String, SecretValue)],
        ) -> BoxFut<'_, i32> {
            let call = (
                cmd.to_vec(),
                user.map(str::to_string),
                workdir.map(str::to_string),
                expose(env),
            );
            self.raw_ttys.lock().unwrap().push(call);
            let ran = match self.raw_failure {
                Some(failure) => Err(failure()),
                None => Ok(self.printing.2),
            };
            Box::pin(async move { ran })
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

    /// A workspace whose config resolves to a non-default `workspaceFolder`.
    fn workspace_with_config() -> (TempDir, std::path::PathBuf) {
        let workspace = TempDir::new().unwrap();
        let devcontainer_dir = workspace.path().join(".devcontainer");
        std::fs::create_dir_all(&devcontainer_dir).unwrap();
        let config_path = devcontainer_dir.join("devcontainer.json");
        std::fs::write(
            &config_path,
            r#"{
                "image": "ubuntu:24.04",
                "workspaceMount": "source=${localWorkspaceFolder},target=/srv/app,type=bind",
                "workspaceFolder": "/srv/app/packages/api"
            }"#,
        )
        .unwrap();
        (workspace, config_path)
    }

    /// [`workspace_with_config`] with a `secrets.json` beside the config, so the
    /// sidecar is found through the real discovery rule rather than a stub.
    fn workspace_with_secrets(file_contents: &str) -> (TempDir, std::path::PathBuf) {
        let (workspace, config_path) = workspace_with_config();
        std::fs::write(
            config_path.parent().unwrap().join("secrets.json"),
            file_contents,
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

    /// A registry whose provider must never be asked anything.
    fn silent_registry(workspace: &Path) -> ProviderRegistry {
        registry_with(workspace, FakeProvider::recording())
    }

    /// For tests that do not look at output; the writers discard it. Stdin is
    /// not a terminal.
    fn silent_stdio() -> CallerIo {
        piped(PipedStdio {
            stdin: Some(Box::new(std::io::Cursor::new(Vec::new()))),
            stdout: Box::new(tokio::io::sink()),
            stderr: Box::new(tokio::io::sink()),
            kill_on_output_failure: false,
        })
    }

    /// A caller whose stdin is not a terminal.
    fn piped(stdio: PipedStdio) -> CallerIo {
        CallerIo {
            stdio,
            stdin_is_terminal: false,
        }
    }

    /// [`silent_stdio`] with a terminal on stdin, as `-t` needs.
    fn silent_terminal() -> CallerIo {
        CallerIo {
            stdin_is_terminal: true,
            ..silent_stdio()
        }
    }

    /// What the command wrote to each host stream, readable once the run has
    /// dropped its ends.
    struct Captured {
        stdout: DuplexStream,
        stderr: DuplexStream,
    }

    /// Two separate writers, so a test can tell which stream a byte took.
    fn captured_stdio(stdin: &[u8]) -> (CallerIo, Captured) {
        let (stdout, stdout_seen) = capture();
        let (stderr, stderr_seen) = capture();
        let stdio = PipedStdio {
            stdin: Some(Box::new(std::io::Cursor::new(stdin.to_vec()))),
            stdout,
            stderr,
            kill_on_output_failure: false,
        };
        let seen = Captured {
            stdout: stdout_seen,
            stderr: stderr_seen,
        };
        (piped(stdio), seen)
    }

    async fn run_cargo_test(
        workspace: &Path,
        runtime: &ExecFakeRuntime,
        options: ExecOptions<'_>,
        stdio: CallerIo,
    ) -> anyhow::Result<i32> {
        run_with_runtime(
            workspace,
            runtime,
            options,
            &words(&["cargo", "test"]),
            &silent_registry(workspace),
            &DevHome::at(workspace.join("dev-home")),
            stdio,
        )
        .await
    }

    fn words(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| arg.to_string()).collect()
    }

    #[tokio::test]
    async fn one_off_exec_runs_in_the_resolved_workspace_folder() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &silent_registry(workspace.path()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should run the command");

        let execs = runtime.piped_commands();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].2.as_deref(), Some("/srv/app/packages/api"));
    }

    /// Every `dev exec` collects this container's abandoned sessions, so a
    /// container stays tidy for whoever reaches it first.
    #[tokio::test]
    async fn a_one_off_command_sweeps_before_it_runs() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &silent_registry(workspace.path()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should run the command");

        assert!(runtime.was_swept());
    }

    /// The command is recorded so that a `dev exec` whose client dies can be
    /// found and ended, rather than running on in the container forever.
    #[tokio::test]
    async fn a_one_off_command_records_itself_and_clears_the_record() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &silent_registry(workspace.path()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should run the command");

        let cmd = &runtime.piped_commands()[0].0;
        assert_eq!(cmd[0], "/bin/sh");
        assert_eq!(cmd[1], "-c");
        assert!(cmd[2].contains("> /tmp/.dev-session-$$"));
        assert!(cmd[2].contains("'exec'"), "recorded as an exec session");
        // The record is cleared on the way out rather than left for whatever
        // reads this container next, and the command's status still reports.
        assert!(cmd[2].contains("\n\"$@\"\n"));
        assert!(cmd[2].contains("rm -f /tmp/.dev-session-$$"));
        assert!(cmd[2].ends_with("exit $__dev_rc"));
    }

    /// The caller's words reach the command as arguments, never as script text,
    /// so nothing in them can be read as syntax by the shell that records it.
    #[tokio::test]
    async fn a_commands_words_are_passed_through_untouched() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let hostile = words(&[
            "python3",
            "-c",
            "print('hi; rm -rf /')",
            "a b c",
            "$(id)",
            "`id`",
            "it's",
            "*",
        ]);

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &hostile,
            &silent_registry(workspace.path()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should run the command");

        let cmd = &runtime.piped_commands()[0].0;
        // $0 names the session, and the caller's words follow it verbatim.
        assert_eq!(cmd[3], "dev-exec");
        assert_eq!(&cmd[4..], hostile.as_slice());
        assert!(!cmd[2].contains("rm -rf"), "no word reached the script");
    }

    /// An image with no shell has nothing to record a session with, and running
    /// the command still matters more than being able to find it later.
    #[tokio::test]
    async fn a_command_still_runs_in_an_image_without_a_shell() {
        let (workspace, config_path) = workspace_with_config();
        let runtime =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).without_a_shell();

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &silent_registry(workspace.path()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should fall back to the bare command");

        let execs = runtime.piped_commands();
        assert_eq!(
            execs.len(),
            1,
            "the probe saw no shell, so only the command"
        );
        assert_eq!(execs[0].0, words(&["cargo", "test"]));
        assert_eq!(execs[0].2.as_deref(), Some("/srv/app/packages/api"));
    }

    /// The same thing, in the shape Docker Desktop actually answers with: the
    /// exec is accepted, and the start failure comes back as a status. Nothing
    /// ran, so the fallback still has to happen — read only from the error, it
    /// would not, and an image without a shell could run nothing at all.
    #[tokio::test]
    async fn a_missing_shell_reported_as_a_status_also_falls_back() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .without_a_shell()
            .reporting_that_as_a_status();

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &silent_registry(workspace.path()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should fall back to the bare command");

        let execs = runtime.piped_commands();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].0, words(&["cargo", "test"]));
        assert_eq!(execs[0].2.as_deref(), Some("/srv/app/packages/api"));
    }

    const TWO_SECRETS: &str = r#"{"version":1,"secrets":{
        "TOKEN":{"provider":"fake","ref":"token","resolve":"exec"},
        "API_KEY":{"provider":"fake","ref":"api","resolve":"exec"}
    }}"#;

    fn answers() -> FakeProvider {
        FakeProvider::answering(&[("TOKEN", "hunter2"), ("API_KEY", "s3cret")])
    }

    /// The whole point of exec-time injection: the command sees values fetched
    /// for this invocation, not whatever was baked in at create.
    #[tokio::test]
    async fn a_one_off_command_carries_the_workspaces_resolved_secrets() {
        let (workspace, config_path) = workspace_with_secrets(TWO_SECRETS);
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let provider = answers();

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &registry_with(workspace.path(), provider.clone()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should run the command");

        assert_eq!(
            runtime.piped_commands()[0].3,
            vec![
                ("TOKEN".to_string(), "hunter2".to_string()),
                ("API_KEY".to_string(), "s3cret".to_string()),
            ]
        );
    }

    /// A second biometric prompt for the same command would be indefensible, so
    /// the one bare run carries what the single resolution produced.
    #[tokio::test]
    async fn secrets_are_resolved_once_per_invocation_not_once_per_exec() {
        let (workspace, config_path) = workspace_with_secrets(TWO_SECRETS);
        let runtime =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).without_a_shell();
        let provider = answers();

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &registry_with(workspace.path(), provider.clone()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should fall back to the bare command");

        let execs = runtime.piped_commands();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].0, words(&["cargo", "test"]));
        assert_eq!(
            execs[0].3,
            vec![pair("TOKEN", "hunter2"), pair("API_KEY", "s3cret")]
        );
        assert_eq!(provider.calls(), 1);
    }

    /// Legacy `createTime: false` means `exec`: fetched for each command, which
    /// is how it stays out of `docker inspect`.
    #[tokio::test]
    async fn a_secret_marked_create_time_false_resolves_at_exec() {
        let (workspace, config_path) = workspace_with_secrets(
            r#"{"version":1,"secrets":{"TOKEN":{"provider":"fake","ref":"token","createTime":false}}}"#,
        );
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &registry_with(workspace.path(), answers()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should run the command");

        assert_eq!(
            runtime.piped_commands()[0].3,
            vec![("TOKEN".to_string(), "hunter2".to_string())]
        );
    }

    #[tokio::test]
    async fn a_workspace_without_secrets_calls_no_provider() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let provider = FakeProvider::recording();

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &registry_with(workspace.path(), provider.clone()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should run the command");

        assert!(runtime.piped_commands()[0].3.is_empty());
        assert_eq!(provider.calls(), 0);
    }

    /// A command that would run without the secret it asked for is worse than
    /// one that does not run, so nothing touches the container first.
    #[tokio::test]
    async fn a_failed_required_secret_stops_the_command_from_running() {
        let (workspace, config_path) = workspace_with_secrets(TWO_SECRETS);
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);

        let err = run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &registry_with(workspace.path(), FakeProvider::failing_for("TOKEN")),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect_err("a required secret that cannot resolve fails the command");

        assert!(err.to_string().contains("TOKEN"), "{err}");
        assert!(runtime.piped_commands().is_empty());
        assert!(!runtime.was_swept());
    }

    #[tokio::test]
    async fn an_optional_secret_that_fails_is_omitted() {
        let (workspace, config_path) = workspace_with_secrets(
            r#"{"version":1,"secrets":{
                "TOKEN":{"provider":"fake","ref":"token","optional":true,"resolve":"exec"},
                "API_KEY":{"provider":"fake","ref":"api","resolve":"exec"}
            }}"#,
        );
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let provider = answers().also_failing_for("TOKEN");

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &registry_with(workspace.path(), provider),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("an optional secret that fails is not fatal");

        assert_eq!(
            runtime.piped_commands()[0].3,
            vec![("API_KEY".to_string(), "s3cret".to_string())]
        );
    }

    /// Values travel as env, outside the argv the recording shell is handed, so
    /// nothing in the container's process table shows them.
    #[tokio::test]
    async fn no_secret_value_reaches_the_recorded_script() {
        let (workspace, config_path) = workspace_with_secrets(TWO_SECRETS);
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &registry_with(workspace.path(), answers()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should run the command");

        let cmd = &runtime.piped_commands()[0].0;
        assert!(cmd[2].contains("dev-session"), "the recording script");
        for word in cmd {
            assert!(!word.contains("hunter2"), "{word}");
            assert!(!word.contains("s3cret"), "{word}");
        }
    }

    /// Sweeping and releasing are dev's own bookkeeping. They need no secret,
    /// so they carry none.
    #[tokio::test]
    async fn dev_s_own_session_commands_carry_no_secrets() {
        let (workspace, config_path) = workspace_with_secrets(TWO_SECRETS);
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);

        run_with_runtime(
            workspace.path(),
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &registry_with(workspace.path(), answers()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should run the command");

        let sessions = runtime.session_execs();
        assert!(!sessions.is_empty(), "the sweep ran");
        for session in sessions {
            assert!(session.3.is_empty());
        }
    }

    /// Dev keeps no cache of its own for `exec` secrets, which is what lets a
    /// rotated one reach the next command without a recreate.
    #[tokio::test]
    async fn nothing_is_remembered_between_invocations() {
        let (workspace, config_path) = workspace_with_secrets(TWO_SECRETS);
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let provider = answers();
        let registry = registry_with(workspace.path(), provider.clone());

        for _ in 0..2 {
            run_with_runtime(
                workspace.path(),
                &runtime,
                PLAIN,
                &words(&["cargo", "test"]),
                &registry,
                &DevHome::at(workspace.path().join("dev-home")),
                silent_stdio(),
            )
            .await
            .expect("dev exec should run the command");
        }

        assert_eq!(provider.calls(), 2);
    }

    async fn run_command(
        workspace: &Path,
        runtime: &ExecFakeRuntime,
        provider: &FakeProvider,
    ) -> anyhow::Result<i32> {
        run_with_runtime(
            workspace,
            runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &registry_with(workspace, provider.clone()),
            &DevHome::at(workspace.join("dev-home")),
            silent_stdio(),
        )
        .await
    }

    fn from_provider() -> FakeProvider {
        FakeProvider::answering(&[("TOKEN", "from-provider")])
    }

    fn pair(key: &str, value: &str) -> (String, String) {
        (key.to_string(), value.to_string())
    }

    #[tokio::test]
    async fn a_create_secret_is_neither_resolved_nor_read() {
        let (workspace, config_path) =
            workspace_with_secrets(&secrets_json(&[("TOKEN", "create")]));
        let runtime =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).storing(&[("TOKEN", "x")]);
        let provider = from_provider();

        run_command(workspace.path(), &runtime, &provider)
            .await
            .expect("dev exec should run the command");

        assert_eq!(provider.calls(), 0);
        assert!(runtime.store_reads().is_empty());
        assert!(runtime.piped_commands()[0].3.is_empty());
    }

    #[tokio::test]
    async fn an_up_secret_is_read_from_the_store_not_resolved() {
        let (workspace, config_path) = workspace_with_secrets(&secrets_json(&[("TOKEN", "up")]));
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .storing(&[("TOKEN", "from-store")]);
        let provider = from_provider();

        run_command(workspace.path(), &runtime, &provider)
            .await
            .expect("dev exec should run the command");

        assert_eq!(provider.calls(), 0);
        let reads = runtime.store_reads();
        assert_eq!(reads.len(), 1);
        assert_eq!(reads[0].1.as_deref(), Some("root"));
        assert!(reads[0].3.is_empty());
        assert_eq!(
            runtime.piped_commands()[0].3,
            vec![pair("TOKEN", "from-store")]
        );
    }

    #[tokio::test]
    async fn an_exec_secret_is_resolved_for_this_command() {
        let (workspace, config_path) = workspace_with_secrets(&secrets_json(&[("TOKEN", "exec")]));
        let runtime =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).storing(&[("TOKEN", "x")]);
        let provider = from_provider();

        run_command(workspace.path(), &runtime, &provider)
            .await
            .expect("dev exec should run the command");

        assert_eq!(provider.calls(), 1);
        assert!(runtime.store_reads().is_empty());
        assert_eq!(
            runtime.piped_commands()[0].3,
            vec![pair("TOKEN", "from-provider")]
        );
    }

    #[tokio::test]
    async fn one_workspace_with_all_three_times_resolves_only_the_exec_key() {
        let (workspace, config_path) = workspace_with_secrets(&secrets_json(&[
            ("C", "create"),
            ("U", "up"),
            ("E", "exec"),
        ]));
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .storing(&[("U", "from-store")]);
        let provider = FakeProvider::answering(&[
            ("C", "c-provider"),
            ("U", "u-provider"),
            ("E", "e-provider"),
        ]);

        run_command(workspace.path(), &runtime, &provider)
            .await
            .expect("dev exec should run the command");

        assert_eq!(provider.batch_keys(), vec![vec!["E".to_string()]]);
        assert_eq!(runtime.store_reads().len(), 1);
        assert_eq!(
            runtime.piped_commands()[0].3,
            vec![pair("U", "from-store"), pair("E", "e-provider")]
        );
    }

    #[tokio::test]
    async fn a_required_up_secret_missing_from_the_store_stops_the_command() {
        let (workspace, config_path) = workspace_with_secrets(&secrets_json(&[
            ("TOKEN", "up"),
            ("API_KEY", "up"),
            ("E", "exec"),
        ]));
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path).storing(&[]);
        let provider = FakeProvider::answering(&[("E", "e-provider")]);

        let err = run_command(workspace.path(), &runtime, &provider)
            .await
            .expect_err("a required up secret that is not stored fails the command");

        let message = err.to_string();
        assert!(message.contains("TOKEN, API_KEY"), "{message}");
        assert!(message.contains("dev up"), "{message}");
        assert_eq!(provider.calls(), 0);
        assert!(runtime.piped_commands().is_empty());
        assert!(!runtime.was_swept());
    }

    #[tokio::test]
    async fn an_optional_up_secret_missing_from_the_store_is_omitted() {
        let (workspace, config_path) = workspace_with_secrets(
            r#"{"version":1,"secrets":{
                "TOKEN":{"provider":"fake","ref":"token","resolve":"up","optional":true},
                "API_KEY":{"provider":"fake","ref":"api_key","resolve":"up"}
            }}"#,
        );
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .storing(&[("API_KEY", "from-store")]);

        run_command(workspace.path(), &runtime, &from_provider())
            .await
            .expect("an optional up secret that is not stored is not fatal");

        assert_eq!(
            runtime.piped_commands()[0].3,
            vec![pair("API_KEY", "from-store")]
        );
    }

    #[tokio::test]
    async fn a_stored_key_the_config_does_not_declare_as_up_is_not_injected() {
        let (workspace, config_path) = workspace_with_secrets(&secrets_json(&[("TOKEN", "up")]));
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .storing(&[("TOKEN", "from-store"), ("OTHER", "leaked")]);

        run_command(workspace.path(), &runtime, &from_provider())
            .await
            .expect("dev exec should run the command");

        assert_eq!(
            runtime.piped_commands()[0].3,
            vec![pair("TOKEN", "from-store")]
        );
    }

    #[tokio::test]
    async fn the_store_is_read_under_the_workspaces_own_key() {
        let (workspace, config_path) = workspace_with_secrets(&secrets_json(&[("TOKEN", "up")]));
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .storing(&[("TOKEN", "from-store")]);

        run_command(workspace.path(), &runtime, &from_provider())
            .await
            .expect("dev exec should run the command");

        let reads = runtime.store_reads();
        let expected = crate::util::naming::workspace_hash(workspace.path());
        assert_eq!(up_store_key(&reads[0].0), Some(expected));
    }

    #[tokio::test]
    async fn an_unreadable_store_leaves_out_optional_up_keys() {
        let (workspace, config_path) = workspace_with_secrets(
            r#"{"version":1,"secrets":{
                "TOKEN":{"provider":"fake","ref":"token","resolve":"up","optional":true},
                "E":{"provider":"fake","ref":"e","resolve":"exec"}
            }}"#,
        );
        let runtime =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).with_an_unreadable_store();
        let provider = FakeProvider::answering(&[("E", "e-provider")]);

        run_command(workspace.path(), &runtime, &provider)
            .await
            .expect("an unreadable store costs only optional up keys");

        assert_eq!(runtime.store_reads().len(), 1);
        assert_eq!(runtime.piped_commands()[0].3, vec![pair("E", "e-provider")]);
    }

    #[tokio::test]
    async fn session_secrets_follow_the_workspace_folder() {
        let (workspace, config_path) = workspace_with_secrets(
            r#"{"version":1,"secrets":{
                "TOKEN":{"provider":"fake","ref":"${containerWorkspaceFolder}/token","resolve":"exec"}
            }}"#,
        );
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let provider = FakeProvider::answering(&[("TOKEN", "v")]);

        run_command(workspace.path(), &runtime, &provider)
            .await
            .expect("dev exec should run the command");

        assert_eq!(
            provider.batches()[0][0].reference(),
            "/srv/app/packages/api/token"
        );
    }

    #[tokio::test]
    async fn the_unreadable_store_warning_carries_the_read_error() {
        let (workspace, config_path) = workspace_with_secrets(
            r#"{"version":1,"secrets":{
                "TOKEN":{"provider":"fake","ref":"token","resolve":"up","optional":true}
            }}"#,
        );
        let runtime =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).with_an_unreadable_store();
        let secrets = crate::devcontainer::secrets::validate::validate_secrets_for_config(
            &DevHome::at(workspace.path().join("dev-home")),
            &config_path,
            &VariableContext::with_default_folder(workspace.path(), None),
            false,
            &registry_with(workspace.path(), from_provider()),
        )
        .unwrap();

        let up = super::read_up_values(&runtime, "container-id", "ab12", &secrets)
            .await
            .expect("only an optional key was wanted");

        assert!(up.values.is_empty());
        let warning = up.warning.expect("a warning");
        assert!(
            warning.starts_with("Warning: could not read the `up` secret store"),
            "{warning}"
        );
        assert!(warning.contains("TOKEN"), "{warning}");
        assert!(
            warning.contains("(exit 1): od is missing in this container"),
            "the read's own error, verbatim: {warning}"
        );
    }

    #[tokio::test]
    async fn an_unreadable_store_fails_a_required_up_key() {
        let (workspace, config_path) = workspace_with_secrets(
            r#"{"version":1,"secrets":{
                "TOKEN":{"provider":"fake","ref":"token","resolve":"up","optional":true},
                "API_KEY":{"provider":"fake","ref":"api_key","resolve":"up"}
            }}"#,
        );
        let runtime =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).with_an_unreadable_store();

        let err = run_command(workspace.path(), &runtime, &from_provider())
            .await
            .expect_err("a required up key needs a readable store");

        assert!(err.to_string().contains("od is missing"), "{err}");
        assert!(runtime.piped_commands().is_empty());
    }

    /// A Compose workspace with no `secrets.json` of its own, under a base file
    /// declaring `TOKEN` at `create`.
    fn compose_workspace_with_base_create_token() -> (TempDir, std::path::PathBuf) {
        let workspace = TempDir::new().unwrap();
        let devcontainer_dir = workspace.path().join(".devcontainer");
        std::fs::create_dir_all(&devcontainer_dir).unwrap();
        let config_path = devcontainer_dir.join("devcontainer.json");
        std::fs::write(
            &config_path,
            r#"{"dockerComposeFile":"compose.yml","service":"app","workspaceFolder":"/app"}"#,
        )
        .unwrap();
        with_base(workspace.path(), &secrets_json(&[("TOKEN", "create")]));
        (workspace, config_path)
    }

    /// `dev up` stores a base `create` key for Compose, so the reader has to
    /// look for it there too and not in an env Compose never set.
    #[tokio::test]
    async fn a_compose_base_create_secret_is_read_from_the_store() {
        let (workspace, config_path) = compose_workspace_with_base_create_token();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .storing(&[("TOKEN", "from-store")]);
        let provider = from_provider();

        run_command(workspace.path(), &runtime, &provider)
            .await
            .expect("dev exec should run the command");

        assert_eq!(provider.calls(), 0);
        assert_eq!(runtime.store_reads().len(), 1);
        assert_eq!(
            runtime.piped_commands()[0].3,
            vec![pair("TOKEN", "from-store")]
        );
    }

    /// The probe's reply decides whether the command is recorded, so only the
    /// runtime saying it could not start the shell may count as a missing one.
    /// A command of the user's that merely exits 127 has already run.
    #[test]
    fn a_command_that_ran_is_never_run_a_second_time() {
        use super::reports_missing_shell;

        let ran = |exit_code, stdout: &str, stderr: &str| ExecResult {
            exit_code,
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
        };

        // The daemon's own announcement, on the stream it really uses.
        let announcement = "OCI runtime exec failed: exec failed: unable to start container \
                            process: exec: \"/bin/sh\": stat /bin/sh: no such file or directory";
        assert!(reports_missing_shell(&ran(127, announcement, "")));

        // The shell started and reported the miss itself.
        assert!(!reports_missing_shell(&ran(
            127,
            "",
            "dev-exec: 1: exec: definitely-not-a-command: not found"
        )));
        // A command of the user's that exits 127 for its own reasons.
        assert!(!reports_missing_shell(&ran(127, "", "usage: ...")));
        // A command that ran, said something, and only then failed — even if
        // what it said quotes the daemon.
        assert!(!reports_missing_shell(&ran(
            127,
            &format!("partial output\n{announcement}"),
            ""
        )));
        // The announcement naming some other missing executable is the
        // command's problem, not the wrapper's.
        assert!(!reports_missing_shell(&ran(
            127,
            "OCI runtime exec failed: exec failed: unable to start container process: \
             exec: \"cargo\": executable file not found in $PATH",
            ""
        )));
        assert!(!reports_missing_shell(&ran(0, "", "")));
    }

    const INTERACTIVE: ExecOptions<'static> = ExecOptions {
        user: None,
        interactive: true,
        tty: false,
    };

    const TTY: ExecOptions<'static> = ExecOptions {
        user: None,
        interactive: true,
        tty: true,
    };

    fn assert_nothing_ran(runtime: &ExecFakeRuntime) {
        assert!(runtime.piped_commands().is_empty());
        assert!(runtime.raw_ttys().is_empty());
        assert!(!runtime.was_swept());
    }

    #[tokio::test]
    async fn a_tty_exec_runs_raw_and_records_an_exec_session() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);

        run_cargo_test(workspace.path(), &runtime, TTY, silent_terminal())
            .await
            .expect("dev exec -it should run the command");

        let calls = runtime.raw_ttys();
        assert_eq!(calls.len(), 1);
        let (cmd, _user, workdir, _env) = &calls[0];
        assert_eq!(cmd[0], "/bin/sh");
        assert!(cmd[2].contains("'exec'") && cmd[2].contains("> /tmp/.dev-session-$$"));
        assert_eq!(cmd[3], "dev-exec");
        assert_eq!(&cmd[4..], &words(&["cargo", "test"])[..]);
        assert_eq!(workdir.as_deref(), Some("/srv/app/packages/api"));
        assert!(runtime.piped_commands().is_empty());
        let buffered = runtime.execs.lock().unwrap().clone();
        assert!(
            buffered
                .iter()
                .all(|(cmd, ..)| crate::session::is_session_machinery(cmd)),
            "the user's command must not run through the buffered exec"
        );
    }

    #[tokio::test]
    async fn a_tty_exec_carries_the_sessions_secrets() {
        let (workspace, config_path) = workspace_with_secrets(TWO_SECRETS);
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);

        run_with_runtime(
            workspace.path(),
            &runtime,
            TTY,
            &words(&["cargo", "test"]),
            &registry_with(workspace.path(), answers()),
            &DevHome::at(workspace.path().join("dev-home")),
            silent_terminal(),
        )
        .await
        .expect("dev exec -it should run the command");

        assert_eq!(
            runtime.raw_ttys()[0].3,
            vec![
                ("TOKEN".to_string(), "hunter2".to_string()),
                ("API_KEY".to_string(), "s3cret".to_string()),
            ]
        );
    }

    #[tokio::test]
    async fn a_tty_exec_passes_the_inner_status_through() {
        for code in [42, 0] {
            let (workspace, config_path) = workspace_with_config();
            let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
                .printing(b"", b"", code);

            let status = run_cargo_test(workspace.path(), &runtime, TTY, silent_terminal())
                .await
                .expect("dev exec -it should run the command");

            assert_eq!(status, code);
        }
    }

    #[tokio::test]
    async fn tty_without_interactive_is_a_usage_error_before_anything_runs() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let options = ExecOptions {
            interactive: false,
            ..TTY
        };

        let result = run_cargo_test(workspace.path(), &runtime, options, silent_terminal()).await;

        assert!(result.as_ref().unwrap_err().to_string().contains("-it"));
        assert_eq!(exit_status(result), 125);
        assert_nothing_ran(&runtime);
    }

    #[tokio::test]
    async fn tty_without_a_terminal_stdin_is_refused_with_dockers_wording() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let result = run_cargo_test(workspace.path(), &runtime, TTY, silent_stdio()).await;

        assert!(
            result
                .as_ref()
                .unwrap_err()
                .to_string()
                .contains("the input device is not a TTY")
        );
        assert_eq!(exit_status(result), 125);
        assert_nothing_ran(&runtime);
    }

    #[tokio::test]
    async fn the_interactive_rule_is_checked_before_the_terminal_rule() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let options = ExecOptions {
            interactive: false,
            ..TTY
        };

        let result = run_cargo_test(workspace.path(), &runtime, options, silent_stdio()).await;

        let message = result.unwrap_err().to_string();
        assert!(message.contains("-it"));
        assert!(!message.contains("not a TTY"));
    }

    #[tokio::test]
    async fn stdin_reaches_the_command_only_with_dash_i() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let (stdio, _seen) = captured_stdio(b"ping\n");

        run_cargo_test(workspace.path(), &runtime, INTERACTIVE, stdio)
            .await
            .expect("dev exec should run the command");

        assert_eq!(runtime.stdin_seen().as_deref(), Some(&b"ping\n"[..]));
    }

    #[tokio::test]
    async fn without_dash_i_the_command_reads_eof_at_once() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let (stdio, _seen) = captured_stdio(b"ping\n");

        run_cargo_test(workspace.path(), &runtime, PLAIN, stdio)
            .await
            .expect("dev exec should run the command");

        assert_eq!(runtime.stdin_seen(), None, "no stdin is attached at all");
    }

    /// T3 reads the protocol from stdout and a process id marker from stderr,
    /// so one byte on the wrong stream breaks one of them.
    #[tokio::test]
    async fn with_dash_i_stdout_and_stderr_stay_apart() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path).printing(
            b"{\"protocol\":1}\n",
            b"PID 4242\n",
            0,
        );
        let (stdio, seen) = captured_stdio(b"{\"type\":\"init\"}\n");

        run_cargo_test(workspace.path(), &runtime, INTERACTIVE, stdio)
            .await
            .expect("dev exec should run the command");

        let stdout = read_captured(seen.stdout).await;
        let stderr = read_captured(seen.stderr).await;
        assert_eq!(stdout, b"{\"protocol\":1}\n");
        assert_eq!(stderr, b"PID 4242\n");
        assert!(!String::from_utf8_lossy(&stdout).contains("PID"));
        assert!(!String::from_utf8_lossy(&stderr).contains("protocol"));
    }

    #[tokio::test]
    async fn binary_output_passes_through_byte_exact_and_streams_stay_apart() {
        let (workspace, config_path) = workspace_with_config();
        let out = [0x00, 0xff, 0xfe, b'\n', 0x80];
        let err = [0xc3, 0x28];
        let runtime =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).printing(&out, &err, 0);
        let (stdio, seen) = captured_stdio(b"");

        run_cargo_test(workspace.path(), &runtime, PLAIN, stdio)
            .await
            .expect("dev exec should run the command");

        assert_eq!(read_captured(seen.stdout).await, out);
        assert_eq!(read_captured(seen.stderr).await, err);
    }

    #[tokio::test]
    async fn output_reaches_the_caller_before_the_command_exits() {
        let (workspace, config_path) = workspace_with_config();
        let release = Arc::new(Notify::new());
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .printing(b"first", b"", 0)
            .holding_until(release.clone());
        let (stdio, mut seen) = captured_stdio(b"");

        let run = run_cargo_test(workspace.path(), &runtime, PLAIN, stdio);
        tokio::pin!(run);
        let mut first = [0u8; 5];
        let budget = std::time::Duration::from_secs(5);
        tokio::select! {
            finished = &mut run => panic!("the command was still held, yet dev exec finished: {finished:?}"),
            read = tokio::time::timeout(budget, seen.stdout.read_exact(&mut first)) => {
                read.expect("output should arrive while the command runs").unwrap();
            }
        }
        assert_eq!(&first, b"first");

        release.notify_one();
        assert_eq!(run.await.unwrap(), 0);
    }

    /// `dev exec -- yes | head -1`: once `head` exits, the output has nowhere
    /// to go. That ends `dev exec` as SIGPIPE ends a local command, silently and
    /// with 141, and hangs up the container's side, which would otherwise run
    /// on with nobody reading it.
    #[tokio::test]
    async fn a_reader_that_goes_away_ends_the_command_as_sigpipe_would() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .printing(b"y\n", b"", 0)
            .recording_its_session();
        let (stdio, seen) = captured_stdio(b"");
        drop(seen.stdout);

        let result = run_cargo_test(workspace.path(), &runtime, PLAIN, stdio).await;

        assert_eq!(result.as_ref().ok(), Some(&141), "{result:?}");
        assert!(runtime.hung_up_the_recorded_session());
    }

    /// `dev exec -it -- yes | head -1`: the same ending through a TTY.
    #[tokio::test]
    async fn a_tty_whose_stdout_reader_went_away_ends_as_sigpipe_would() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .failing_the_tty_with(|| DevError::HostOutputClosed(broken_pipe()))
            .recording_its_session();

        let result = run_cargo_test(workspace.path(), &runtime, TTY, silent_terminal()).await;

        assert_eq!(result.as_ref().ok(), Some(&141), "{result:?}");
        assert!(runtime.hung_up_the_recorded_session());
    }

    /// A key write into the container failing has the I/O kind a closed host
    /// stdout has, and is `dev` failing, not its reader going away. The
    /// command may still be running, so its session is hung up all the same.
    #[tokio::test]
    async fn a_key_write_the_container_refused_is_a_dev_failure_not_sigpipe() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .failing_the_tty_with(|| DevError::Io(broken_pipe()))
            .recording_its_session();

        let result = run_cargo_test(workspace.path(), &runtime, TTY, silent_terminal()).await;

        assert_eq!(exit_status(result), 125);
        assert!(runtime.hung_up_the_recorded_session());
    }

    fn broken_pipe() -> std::io::Error {
        std::io::Error::from(std::io::ErrorKind::BrokenPipe)
    }

    /// The release after the reader went away gives up on a daemon that never
    /// answers, at its budget and not before.
    #[tokio::test(start_paused = true)]
    async fn a_release_after_the_reader_went_away_is_bounded() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .printing(b"y\n", b"", 0)
            .recording_its_session()
            .never_answering_a_release();
        let (stdout, reader) = capture();
        drop(reader);
        let started = tokio::time::Instant::now();

        let ended = bounded_by_twice_the_budget(attend_piped(
            &runtime,
            stdout,
            ShellProbe::Present,
            ScriptedSignals::after(&[]),
        ))
        .await;

        assert_eq!(ended.unwrap(), Outcome::OutputClosed);
        assert_eq!(started.elapsed(), crate::session::RELEASE_BUDGET);
    }

    /// The release on a signal gives up the same way.
    #[tokio::test(start_paused = true)]
    async fn a_release_after_a_signal_is_bounded() {
        const SIGNAL_AT: std::time::Duration = std::time::Duration::from_secs(1);
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .holding_until(Arc::new(Notify::new()))
            .recording_its_session()
            .never_answering_a_release();
        let signals = ScriptedSignals::after(&[(SIGNAL_AT, libc::SIGTERM)]);
        let started = tokio::time::Instant::now();

        let ended = bounded_by_twice_the_budget(attend_piped(
            &runtime,
            Box::new(tokio::io::sink()),
            ShellProbe::Present,
            signals,
        ))
        .await;

        assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGTERM));
        assert_eq!(
            started.elapsed(),
            SIGNAL_AT + crate::session::RELEASE_BUDGET
        );
    }

    /// Fails the test, rather than hanging it, when a release is not bounded.
    /// Registered before anything idles, so under a paused clock it cannot
    /// fire ahead of the budget it is checking.
    async fn bounded_by_twice_the_budget<T>(work: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(crate::session::RELEASE_BUDGET * 2, work)
            .await
            .expect("the release must give up within its budget")
    }

    /// Attend one piped `yes` writing to `stdout`, as this process.
    async fn attend_piped(
        runtime: &ExecFakeRuntime,
        stdout: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
        probe: ShellProbe,
        signals: ScriptedSignals,
    ) -> Result<Outcome, DevError> {
        let host = crate::session::HostIdentity {
            pid: std::process::id(),
            start: "start".to_string(),
            tty: "-".to_string(),
        };
        let target = ExecTarget {
            runtime,
            container_id: "container-id",
            user: None,
            workdir: "/srv/app",
            host: &host,
            secrets: &[],
        };
        let io = ExecIo::Piped(PipedStdio {
            stdin: None,
            stdout,
            stderr: Box::new(tokio::io::sink()),
            kill_on_output_failure: false,
        });
        attend_command(&target, &words(&["yes"]), probe, io, signals).await
    }

    /// An image without a shell recorded nothing, so a reader going away ends
    /// the run as SIGPIPE would with no release: one would only fail reading
    /// markers with the missing `/bin/sh` and warn about sessions never made.
    #[tokio::test]
    async fn a_shell_less_run_whose_reader_went_away_ends_as_sigpipe_without_a_release() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .without_a_shell()
            .printing(b"y\n", b"", 0);
        let (stdio, seen) = captured_stdio(b"");
        drop(seen.stdout);

        let result = run_cargo_test(workspace.path(), &runtime, PLAIN, stdio).await;

        assert_eq!(result.as_ref().ok(), Some(&141), "{result:?}");
        assert!(!runtime.tried_a_release());
    }

    /// `dev` failing on a shell-less run is 125 with no release either.
    #[tokio::test]
    async fn a_shell_less_run_dev_failed_exits_125_without_a_release() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .without_a_shell()
            .refusing_the_exec();

        let result = run_cargo_test(workspace.path(), &runtime, PLAIN, silent_stdio()).await;

        assert_eq!(exit_status(result), 125);
        assert!(!runtime.tried_a_release());
    }

    /// A signal hangs up the session a recorded run left.
    #[tokio::test]
    async fn a_signal_hangs_up_a_recorded_run() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .holding_until(Arc::new(Notify::new()))
            .recording_its_session();
        let signals = ScriptedSignals::after(&[(std::time::Duration::ZERO, libc::SIGTERM)]);

        let ended = attend_piped(
            &runtime,
            Box::new(tokio::io::sink()),
            ShellProbe::Present,
            signals,
        )
        .await;

        assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGTERM));
        assert!(runtime.hung_up_the_recorded_session());
    }

    /// A signal ends a shell-less run with no release, as nothing was recorded.
    #[tokio::test]
    async fn a_signal_ends_a_shell_less_run_without_a_release() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .without_a_shell()
            .holding_until(Arc::new(Notify::new()));
        let signals = ScriptedSignals::after(&[(std::time::Duration::ZERO, libc::SIGTERM)]);

        let ended = attend_piped(
            &runtime,
            Box::new(tokio::io::sink()),
            ShellProbe::Missing,
            signals,
        )
        .await;

        assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGTERM));
        assert!(!runtime.tried_a_release());
    }

    /// Only a run with no session to hang up asks the runtime to kill the
    /// command once its output fails; a kill would skip a recorded session's
    /// traps.
    #[tokio::test]
    async fn only_a_shell_less_run_asks_to_be_killed_when_its_output_fails() {
        let (workspace, config_path) = workspace_with_config();
        let recorded = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let shell_less =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).without_a_shell();

        run_cargo_test(workspace.path(), &recorded, PLAIN, silent_stdio())
            .await
            .unwrap();
        run_cargo_test(workspace.path(), &shell_less, PLAIN, silent_stdio())
            .await
            .unwrap();

        assert_eq!(recorded.kill_on_output_failure_asked(), vec![false]);
        assert_eq!(shell_less.kill_on_output_failure_asked(), vec![true]);
    }

    #[tokio::test]
    async fn the_inner_status_is_returned() {
        let (workspace, config_path) = workspace_with_config();
        let runtime =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).printing(b"", b"", 3);

        let result = run_cargo_test(workspace.path(), &runtime, PLAIN, silent_stdio()).await;

        assert_eq!(*result.as_ref().unwrap(), 3);
        assert_eq!(exit_status(result), 3);
    }

    #[tokio::test]
    async fn dev_s_own_failures_exit_125() {
        let (workspace, config_path) = workspace_with_config();
        let none_running = ExecFakeRuntime::without_a_container(workspace.path(), &config_path);
        let result = run_cargo_test(workspace.path(), &none_running, PLAIN, silent_stdio()).await;
        assert_eq!(exit_status(result), 125);
        assert!(none_running.piped_commands().is_empty());

        let refusing =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).refusing_the_exec();
        let result = run_cargo_test(workspace.path(), &refusing, PLAIN, silent_stdio()).await;
        assert_eq!(exit_status(result), 125);

        let (secret_workspace, secret_config) = workspace_with_secrets(TWO_SECRETS);
        let runtime = ExecFakeRuntime::running_for(secret_workspace.path(), &secret_config);
        let result = run_command(
            secret_workspace.path(),
            &runtime,
            &FakeProvider::failing_for("TOKEN"),
        )
        .await;
        assert_eq!(exit_status(result), 125);
        assert!(runtime.piped_commands().is_empty());

        assert_eq!(exit_status(Ok(0)), 0);
    }

    #[tokio::test]
    async fn dash_i_in_an_image_without_a_shell_runs_the_bare_command_once_with_stdin() {
        let (workspace, config_path) = workspace_with_config();
        let runtime =
            ExecFakeRuntime::running_for(workspace.path(), &config_path).without_a_shell();
        let (stdio, _seen) = captured_stdio(b"data");

        run_cargo_test(workspace.path(), &runtime, INTERACTIVE, stdio)
            .await
            .expect("an image without a shell still runs the command");

        let execs = runtime.piped_commands();
        assert_eq!(execs.len(), 1);
        assert_eq!(execs[0].0, words(&["cargo", "test"]));
        assert_eq!(runtime.stdin_seen().as_deref(), Some(&b"data"[..]));
    }

    /// The stdin of the failed attempt may already be gone, so the bare command
    /// is never run after a recorded one.
    #[tokio::test]
    async fn a_shell_missing_only_at_run_time_is_an_error_never_a_rerun() {
        for options in [INTERACTIVE, PLAIN] {
            let (workspace, config_path) = workspace_with_config();
            let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
                .losing_its_shell_before_the_run();
            let (stdio, _seen) = captured_stdio(b"data");

            let result = run_cargo_test(workspace.path(), &runtime, options, stdio).await;

            let message = format!("{:#}", result.as_ref().expect_err("a dev failure"));
            assert!(
                message.contains("no /bin/sh to record the session with; nothing ran"),
                "{message}"
            );
            assert_eq!(exit_status(result), 125);
            let execs = runtime.piped_commands();
            assert_eq!(execs.len(), 1, "interactive: {}", options.interactive);
            assert_eq!(execs[0].0[0], "/bin/sh");
        }
    }
}
