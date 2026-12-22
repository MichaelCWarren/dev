use std::path::Path;

use crate::commands::provider_registry_in;
use crate::commands::session_workspace::SessionWorkspace;
use crate::devcontainer::compose::load_workspace_config_or_warn;
use crate::devcontainer::config::DevcontainerConfig;
use crate::devcontainer::secrets::up_store::read_up_store;
use crate::devcontainer::secrets::validate::validate_secrets_for_config;
use crate::devcontainer::secrets::{
    ProviderRegistry, ResolveTime, SecretRef, SecretValue, ValidatedSecrets,
};
use crate::error::DevError;
use crate::runtime::UnrecordedRun;
use crate::runtime::stop::{StopControl, unrecorded_run};
use crate::runtime::{
    ContainerInfo, ContainerRuntime, ExecResult, PipedStdio, detect_runtime,
    find_running_container, resolve_remote_user,
};
use crate::session::{self, SessionKind};
use crate::util::naming::workspace_hash;
use crate::util::paths::DevHome;
use crate::util::process::watch_signal;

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
        let dev_home = DevHome::current();
        let workspace = SessionWorkspace::find(runtime.as_ref(), workspace).await?;
        let registry = provider_registry_in(&dev_home, &workspace.owner, &mut std::io::stderr());
        run_with_runtime(
            workspace,
            runtime.as_ref(),
            options,
            cmd,
            &registry,
            &dev_home,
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
    workspace: impl Into<SessionWorkspace>,
    runtime: &dyn crate::runtime::ContainerRuntime,
    options: ExecOptions<'_>,
    cmd: &[String],
    registry: &ProviderRegistry,
    dev_home: &DevHome,
    caller: CallerIo,
) -> anyhow::Result<i32> {
    check_tty_request(&options, caller.stdin_is_terminal)?;
    let workspace = workspace.into();
    let container = find_running_container(runtime, &workspace.owner)
        .await?
        .ok_or_else(|| {
            anyhow::anyhow!("No running container found for this workspace. Run `dev up` first.")
        })?;

    let setup = prepare_session(
        runtime,
        &container,
        options.user,
        &workspace,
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
    match attend_command(&target, cmd, probe, io, signals, &mut std::io::stderr()).await? {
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
    workspace: &SessionWorkspace,
    registry: &ProviderRegistry,
    dev_home: &DevHome,
) -> anyhow::Result<SessionSetup> {
    let (config_path, config) =
        load_workspace_config_or_warn(dev_home, &workspace.owner, runtime.runtime_name()).unzip();
    let user = resolve_user(runtime, &container.image, explicit_user, config.as_ref()).await?;
    let workdir = workspace
        .workdir(runtime, &container.id, config.as_ref(), user.as_deref())
        .await?;

    // Before the sweep, so a bad reference leaves the container exactly as it
    // was found, and after the container lookup, so a workspace with nothing
    // running never costs a provider prompt.
    let secrets = session_secrets(
        runtime,
        &container.id,
        config_path.as_deref(),
        config.as_ref(),
        &workspace.owner,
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
    resolve_exec_values_to(registry, secrets, &mut std::io::stderr()).await
}

async fn resolve_exec_values_to(
    registry: &ProviderRegistry,
    secrets: &ValidatedSecrets,
    warnings_out: &mut dyn std::io::Write,
) -> Result<Vec<(String, SecretValue)>, DevError> {
    let entries: Vec<SecretRef> = secrets.entries_at(ResolveTime::Exec).cloned().collect();
    let resolution = registry.resolve_all(&entries).await?;
    crate::commands::print_warnings(warnings_out, resolution.report.warnings());
    Ok(resolution.values)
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

/// How a `dev exec` command talks to the caller. A run that recorded no
/// session carries the runtime's half of a stop request in either variant.
enum ExecIo {
    /// Separate byte streams; stdin only with `-i`.
    Piped(PipedStdio),
    /// The caller's terminal, with keystrokes forwarded untouched.
    RawTty(Option<UnrecordedRun>),
}

impl ExecIo {
    fn chosen(options: &ExecOptions<'_>, stdio: PipedStdio) -> Self {
        if options.tty {
            return Self::RawTty(None);
        }
        if options.interactive {
            return Self::Piped(stdio);
        }
        Self::Piped(PipedStdio {
            stdin: None,
            ..stdio
        })
    }

    /// With no session to hang up, the runtime is the only thing that can stop
    /// the command, so it gets the means to hear a stop request.
    fn unrecorded(self, run: UnrecordedRun) -> Self {
        match self {
            Self::Piped(stdio) => Self::Piped(PipedStdio {
                unrecorded: Some(run),
                ..stdio
            }),
            Self::RawTty(_) => Self::RawTty(Some(run)),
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
///   have started, then 125, with the error printed. A failure the runtime
///   marked as raised before the start is not released.
///
/// A failed write into the container or to stderr is never the third case.
/// Every release is bounded by [`session::RELEASE_BUDGET`]. No runtime stops
/// a recorded command itself. Without a shell (`ShellProbe::Missing`) nothing
/// was recorded, so no release is attempted. Instead the runtime is handed a
/// stop request to act on, and when an abnormal ending (a signal included) of
/// a run that did not fail before its start is not confirmed as stopped, one
/// warning to `warnings` says the command may still be running. Only the
/// runtime's confirmation says it is not.
async fn attend_command(
    target: &ExecTarget<'_>,
    cmd: &[String],
    probe: ShellProbe,
    io: ExecIo,
    signals: impl SignalSource,
    warnings: &mut (dyn std::io::Write + Send),
) -> Result<Outcome, DevError> {
    match probe {
        ShellProbe::Present => attend_recorded(target, cmd, io, signals).await,
        ShellProbe::Missing => attend_unrecorded(target, cmd, io, signals, warnings).await,
    }
}

async fn attend_recorded(
    target: &ExecTarget<'_>,
    cmd: &[String],
    io: ExecIo,
    signals: impl SignalSource,
) -> Result<Outcome, DevError> {
    let running = run_command_once(target, cmd, ShellProbe::Present, io);
    let result = until_signalled(running, signals, target).await;
    if matches!(&result, Ok(ran) if failed_after_start(ran)) {
        release_own_sessions(target).await;
    }
    outcome_of(result)
}

async fn attend_unrecorded(
    target: &ExecTarget<'_>,
    cmd: &[String],
    io: ExecIo,
    signals: impl SignalSource,
    warnings: &mut (dyn std::io::Write + Send),
) -> Result<Outcome, DevError> {
    let (stop, run) = unrecorded_run();
    let running = run_command_once(target, cmd, ShellProbe::Missing, io.unrecorded(run));
    let result = until_signalled_unrecorded(running, signals, &stop).await;
    let may_be_running = match &result {
        Ok(ran) => failed_after_start(ran),
        Err(signalled) => signalled
            .resolved
            .as_ref()
            .is_none_or(DevError::may_have_started),
    };
    if may_be_running && !stop.confirmed_stopped() {
        crate::commands::print_warnings(warnings, [LEFT_RUNNING_NOTE.to_string()]);
    }
    outcome_of(result.map_err(|signalled| signalled.signal))
}

/// A failure the command may have started before, so may have left running.
fn failed_after_start(ran: &Result<i32, DevError>) -> bool {
    ran.is_err() && DevError::may_have_started(ran)
}

/// The note for an abnormal ending the runtime did not confirm it stopped.
const LEFT_RUNNING_NOTE: &str = "Warning: the image has no /bin/sh, so dev could not stop the command; it may still be running in the container";

fn outcome_of(result: Result<Result<i32, DevError>, i32>) -> Result<Outcome, DevError> {
    match result {
        Ok(Ok(code)) => Ok(Outcome::Finished(code)),
        Ok(Err(DevError::HostOutputClosed(_))) => Ok(Outcome::OutputClosed),
        Ok(Err(failed)) => Err(failed),
        Err(signal) => Ok(Outcome::Signalled(signal)),
    }
}

async fn release_own_sessions(target: &ExecTarget<'_>) {
    let (runtime, container_id, user) = (target.runtime, target.container_id, target.user);
    session::release_own_sessions_bounded(
        runtime,
        container_id,
        user,
        target.host.pid,
        &mut std::io::stderr(),
    )
    .await;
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

/// Fails the test, rather than hanging it, when a release is not bounded.
/// Registered before anything idles, so under a paused clock it cannot fire
/// ahead of the budget it is checking.
#[cfg(test)]
pub(crate) async fn bounded_by_twice_the_budget<T>(
    work: impl std::future::Future<Output = T>,
) -> T {
    tokio::time::timeout(session::RELEASE_BUDGET * 2, work)
        .await
        .expect("the release must give up within its budget")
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
        use tokio::signal::unix::SignalKind;
        Ok(Self {
            interrupt: watch_signal(SignalKind::interrupt(), "SIGINT")
                .map_err(anyhow::Error::msg)?,
            terminate: watch_signal(SignalKind::terminate(), "SIGTERM")
                .map_err(anyhow::Error::msg)?,
            hangup: watch_signal(SignalKind::hangup(), "SIGHUP").map_err(anyhow::Error::msg)?,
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
) -> Result<F::Output, i32> {
    let mut work = Box::pin(work);
    let signalled = tokio::select! {
        output = &mut work => return Ok(output),
        signal = signals.next() => signal,
    };
    drop(work);
    release_own_sessions(target).await;
    Err(signalled)
}

/// A signal that ended an unrecorded run, and what the run resolved to while
/// exec waited for its stop, if it did.
struct SignalledRun<T> {
    signal: i32,
    resolved: Option<T>,
}

/// [`until_signalled`] for a run that recorded no session, so there is nothing
/// to release. A runtime still holding the run is asked to stop it, and waited
/// for up to [`session::RELEASE_BUDGET`]; a second signal ends that wait.
/// Either way the first signal is the answer.
async fn until_signalled_unrecorded<F: std::future::Future>(
    work: F,
    mut signals: impl SignalSource,
    stop: &StopControl,
) -> Result<F::Output, SignalledRun<F::Output>> {
    let mut work = Box::pin(work);
    let signal = tokio::select! {
        output = &mut work => return Ok(output),
        signal = signals.next() => signal,
    };
    let resolved = if stop.request_stop(signal) {
        wait_for_stop(&mut work, &mut signals).await
    } else {
        None
    };
    Err(SignalledRun { signal, resolved })
}

/// The run's result, if it resolves in time. The caller reads from it only
/// whether the start failed: the runtime's confirmation alone says whether a
/// command that started is still running.
async fn wait_for_stop<F: std::future::Future + Unpin>(
    work: &mut F,
    signals: &mut impl SignalSource,
) -> Option<F::Output> {
    tokio::select! {
        resolved = tokio::time::timeout(session::RELEASE_BUDGET, work) => resolved.ok(),
        _ = signals.next() => None,
    }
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
        ShellProbe::Missing => (cmd.to_vec(), io),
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
        ExecIo::RawTty(unrecorded) => {
            runtime
                .exec_interactive_raw(container_id, &argv, user, workdir, secrets, unrecorded)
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
        Err(e) if runtime.exec_reports_missing_command(&e) => {
            Err(DevError::not_started(DevError::Runtime(format!(
                "the container has no /bin/sh to record the session with; nothing ran: {e}"
            ))))
        }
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
        CallerIo, ExecIo, ExecOptions, ExecTarget, LEFT_RUNNING_NOTE, Outcome, ScriptedSignals,
        ShellProbe, attend_command, bounded_by_twice_the_budget, exit_status, run_with_runtime,
    };
    use crate::commands::session_workspace::SessionWorkspace;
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
        ExecResult, ImageMetadata, PipedStdio, UnrecordedRun,
    };
    use crate::util::paths::DevHome;
    use crate::util::workspace::link_worktree;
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
        refuses_before_the_start: bool,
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
        /// Whether an `UnrecordedRun` came with each user command.
        unrecorded_runs: Arc<Mutex<Vec<bool>>>,
        stopping: Stopping,
        /// Confirms the stop of a run that ends in an error.
        stops_itself_on_failure: bool,
        stops_requested: Arc<Mutex<Vec<i32>>>,
        /// The exit status of a `test` on a path in the container.
        probe_status: fn(&str) -> i32,
    }

    /// How a held run answers a stop request.
    #[derive(Clone, Copy, PartialEq)]
    enum Stopping {
        /// The run is dropped at once, as a runtime that cannot stop one does.
        DropsTheRun,
        WhenAsked,
        Never,
        /// The request is heard, but the command runs on until it is released,
        /// and its exit is then confirmed, as Apple confirms every exit it sees.
        Ignored,
        /// The request is heard and the run resolves `Ok(143)` unconfirmed: a
        /// runtime that reports a status it never saw the process exit with.
        KilledUnseen,
        /// The request arrives during start-up and the start then fails, so
        /// the run resolves as never started.
        FailsToStart,
        /// The request is heard and the run resolves as `dev` failing after
        /// the start, confirming nothing.
        FailsAfterTheStart,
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
                    ports: Vec::new(),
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
                refuses_before_the_start: false,
                holds_until: None,
                raw_ttys: Arc::new(Mutex::new(Vec::new())),
                recorded_marker: None,
                release_never_answers: false,
                raw_failure: None,
                releases_tried: Arc::new(Mutex::new(0)),
                unrecorded_runs: Arc::new(Mutex::new(Vec::new())),
                stopping: Stopping::DropsTheRun,
                stops_itself_on_failure: false,
                stops_requested: Arc::new(Mutex::new(Vec::new())),
                probe_status: |_| 0,
            }
        }

        fn answering_probes(mut self, status: fn(&str) -> i32) -> Self {
            self.probe_status = status;
            self
        }

        fn tried_a_release(&self) -> bool {
            *self.releases_tried.lock().unwrap() > 0
        }

        fn unrecorded_runs(&self) -> Vec<bool> {
            self.unrecorded_runs.lock().unwrap().clone()
        }

        fn stops_requested(&self) -> Vec<i32> {
            self.stops_requested.lock().unwrap().clone()
        }

        /// A held run stops when asked, confirms it, and resolves `Ok(0)` so a
        /// run result taken for the outcome would show.
        fn stopping_when_asked(mut self) -> Self {
            self.stopping = Stopping::WhenAsked;
            self
        }

        /// A held run hears the request and never resolves.
        fn never_stopping(mut self) -> Self {
            self.stopping = Stopping::Never;
            self
        }

        /// A held run hears the request but ends only when released.
        fn ignoring_a_stop(mut self) -> Self {
            self.stopping = Stopping::Ignored;
            self
        }

        /// A held run resolves `Ok` on a request without confirming a stop.
        fn killing_without_seeing_the_exit(mut self) -> Self {
            self.stopping = Stopping::KilledUnseen;
            self
        }

        /// A held run hears the request, then fails to start.
        fn failing_to_start_after_a_stop(mut self) -> Self {
            self.stopping = Stopping::FailsToStart;
            self
        }

        /// A held run hears the request, then fails after its start.
        fn failing_after_the_start_on_a_stop(mut self) -> Self {
            self.stopping = Stopping::FailsAfterTheStart;
            self
        }

        /// Holds the run as well, as a runtime that stops one has to.
        fn stopping_itself_when_it_fails(mut self) -> Self {
            self.stops_itself_on_failure = true;
            self.stopping = Stopping::WhenAsked;
            self
        }

        /// The run, unless this runtime drops it at once.
        fn held(&self, unrecorded: Option<UnrecordedRun>) -> Option<UnrecordedRun> {
            unrecorded.filter(|_| self.stopping != Stopping::DropsTheRun)
        }

        /// Ends the run as the user's command would: held until released, and
        /// stopped on a request when this runtime stops runs.
        async fn hold_the_run(
            &self,
            unrecorded: &mut Option<UnrecordedRun>,
            exit: i32,
        ) -> Result<i32, DevError> {
            let Some(release) = self.holds_until.clone() else {
                return Ok(exit);
            };
            let Some(run) = unrecorded.as_mut() else {
                release.notified().await;
                return Ok(exit);
            };
            tokio::select! {
                () = release.notified() => Ok(exit),
                signal = run.stop_requested() => {
                    self.stops_requested.lock().unwrap().push(signal);
                    match self.stopping {
                        Stopping::Never => std::future::pending::<()>().await,
                        Stopping::Ignored => {
                            release.notified().await;
                            run.confirm_stopped();
                            return Ok(exit);
                        }
                        Stopping::KilledUnseen => return Ok(128 + libc::SIGTERM),
                        Stopping::FailsToStart => {
                            return Err(DevError::not_started(DevError::Runtime(
                                REFUSED_BEFORE_THE_START.into(),
                            )));
                        }
                        Stopping::FailsAfterTheStart => {
                            return Err(DevError::Runtime("exec refused".into()));
                        }
                        _ => {}
                    }
                    run.confirm_stopped();
                    Ok(0)
                }
            }
        }

        fn confirm_a_failure_stopped(
            &self,
            ran: &Result<i32, DevError>,
            unrecorded: &Option<UnrecordedRun>,
        ) {
            if let (Err(_), Some(run), true) = (ran, unrecorded, self.stops_itself_on_failure) {
                run.confirm_stopped();
            }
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

        fn also_running_for(mut self, workspace: &Path, config_path: &Path) -> Self {
            let mut container = Self::running_for(workspace, config_path)
                .containers
                .remove(0);
            container.id = "worktree-container-id".to_string();
            self.containers.push(container);
            self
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

        fn refusing_before_the_start(mut self) -> Self {
            self.refuses_before_the_start = true;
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
            let mut reply = self.bookkeeping_reply(cmd);
            if let ([test, _, path], Ok(result)) = (cmd, &mut reply)
                && test == "test"
            {
                result.exit_code = (self.probe_status)(path);
            }
            Box::pin(async move { reply })
        }

        fn exec_reports_missing_command(&self, error: &DevError) -> bool {
            matches!(error.without_start_mark(), DevError::Runtime(message) if message.contains("no such file"))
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
            self.unrecorded_runs
                .lock()
                .unwrap()
                .push(stdio.unrecorded.is_some());
            let mut unrecorded = self.held(stdio.unrecorded.take());
            let no_shell = (self.without_a_shell || self.shell_lost_before_the_run)
                && cmd.first().is_some_and(|arg| arg == "/bin/sh");
            let refuses = self.refuses_the_exec;
            let refuses_before_the_start = self.refuses_before_the_start;
            let (out, err, exit) = self.printing.clone();
            let stdin_seen = self.stdin_seen.clone();
            Box::pin(async move {
                let ran = async {
                    if no_shell {
                        return Err(DevError::not_started(DevError::Runtime(
                            r#"exec: "/bin/sh": no such file or directory"#.into(),
                        )));
                    }
                    if refuses_before_the_start {
                        return Err(DevError::not_started(DevError::Runtime(
                            REFUSED_BEFORE_THE_START.into(),
                        )));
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
                    self.hold_the_run(&mut unrecorded, exit).await
                }
                .await;
                self.confirm_a_failure_stopped(&ran, &unrecorded);
                ran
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
            unrecorded: Option<UnrecordedRun>,
        ) -> BoxFut<'_, i32> {
            let call = (
                cmd.to_vec(),
                user.map(str::to_string),
                workdir.map(str::to_string),
                expose(env),
            );
            self.raw_ttys.lock().unwrap().push(call);
            self.unrecorded_runs
                .lock()
                .unwrap()
                .push(unrecorded.is_some());
            let mut unrecorded = self.held(unrecorded);
            Box::pin(async move {
                let ran = match self.raw_failure {
                    Some(failure) => Err(failure()),
                    None => self.hold_the_run(&mut unrecorded, self.printing.2).await,
                };
                self.confirm_a_failure_stopped(&ran, &unrecorded);
                ran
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
            unrecorded: None,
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
            unrecorded: None,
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

    /// A main checkout configured by [`workspace_with_config`], and a git
    /// worktree of it at `worktree` with a config of its own.
    fn worktree_of(main: &Path, worktree: &Path) -> std::path::PathBuf {
        let git_dir = main.join(".git/worktrees/fix");
        link_worktree(&git_dir, worktree, git_dir.to_str().unwrap());
        std::fs::create_dir_all(worktree.join(".devcontainer")).unwrap();
        let config_path = worktree.join(".devcontainer/devcontainer.json");
        std::fs::write(
            &config_path,
            r#"{"image": "ubuntu:24.04", "workspaceFolder": "/own"}"#,
        )
        .unwrap();
        config_path
    }

    /// Runs a command the way [`super::run`] does from `workspace`, and returns
    /// the directory it ran in.
    async fn workdir_from(
        workspace: &Path,
        runtime: &ExecFakeRuntime,
    ) -> anyhow::Result<Option<String>> {
        let found = SessionWorkspace::find(runtime, workspace).await?;
        let registry = silent_registry(&found.owner);
        let dev_home = DevHome::at(workspace.join("dev-home"));
        let cmd = words(&["cargo", "test"]);
        run_with_runtime(
            found,
            runtime,
            PLAIN,
            &cmd,
            &registry,
            &dev_home,
            silent_stdio(),
        )
        .await?;
        Ok(runtime.piped_commands()[0].2.clone())
    }

    #[tokio::test]
    async fn a_worktree_inside_the_main_checkout_runs_under_its_mount() {
        let (main, config_path) = workspace_with_config();
        let root = main.path().canonicalize().unwrap();
        let worktree = root.join(".worktrees/fix");
        worktree_of(&root, &worktree);
        let runtime = ExecFakeRuntime::running_for(&root, &config_path);

        let workdir = workdir_from(&worktree, &runtime).await.unwrap();

        assert_eq!(workdir.as_deref(), Some("/srv/app/.worktrees/fix"));
    }

    #[tokio::test]
    async fn a_worktree_mounted_at_its_host_path_runs_there() {
        let (main, config_path) = workspace_with_config();
        let root = main.path().canonicalize().unwrap();
        let elsewhere = TempDir::new().unwrap();
        worktree_of(&root, elsewhere.path());
        let runtime = ExecFakeRuntime::running_for(&root, &config_path);

        let workdir = workdir_from(elsewhere.path(), &runtime).await.unwrap();

        assert_eq!(workdir.as_deref(), elsewhere.path().to_str());
    }

    /// A compose file can mount the checkout above `workspaceFolder`.
    #[tokio::test]
    async fn a_compose_worktree_is_found_above_the_workspace_folder() {
        let (main, config_path) = workspace_with_config();
        std::fs::write(
            &config_path,
            r#"{
                "dockerComposeFile": "compose.yml",
                "service": "app",
                "workspaceMount": "source=/x,target=/ignored,type=bind",
                "workspaceFolder": "/srv/app/packages/api"
            }"#,
        )
        .unwrap();
        let root = main.path().canonicalize().unwrap();
        let worktree = root.join(".worktrees/fix");
        worktree_of(&root, &worktree);
        let runtime = ExecFakeRuntime::running_for(&root, &config_path)
            .answering_probes(|path| i32::from(path != "/srv/app/.worktrees/fix/.git"));

        let workdir = workdir_from(&worktree, &runtime).await.unwrap();

        assert_eq!(workdir.as_deref(), Some("/srv/app/.worktrees/fix"));
    }

    #[tokio::test]
    async fn a_probe_that_could_not_run_is_not_called_a_missing_mount() {
        let (main, config_path) = workspace_with_config();
        let elsewhere = TempDir::new().unwrap();
        worktree_of(main.path(), elsewhere.path());
        let runtime =
            ExecFakeRuntime::running_for(main.path(), &config_path).answering_probes(|_| 127);

        let err = workdir_from(elsewhere.path(), &runtime).await.unwrap_err();

        assert!(err.to_string().contains("`test` exited 127"), "{err}");
    }

    #[tokio::test]
    async fn a_worktree_the_main_container_cannot_see_is_an_error() {
        let (main, config_path) = workspace_with_secrets(TWO_SECRETS);
        let elsewhere = TempDir::new().unwrap();
        worktree_of(main.path(), elsewhere.path());
        let runtime =
            ExecFakeRuntime::running_for(main.path(), &config_path).answering_probes(|_| 1);
        let provider = FakeProvider::recording();

        let found = SessionWorkspace::find(&runtime, elsewhere.path())
            .await
            .unwrap();
        let err = run_with_runtime(
            found,
            &runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            &registry_with(main.path(), provider.clone()),
            &DevHome::at(elsewhere.path().join("dev-home")),
            silent_stdio(),
        )
        .await
        .unwrap_err();

        assert!(err.to_string().contains("is not mounted in it"), "{err}");
        assert!(err.to_string().contains("dev up"), "{err}");
        assert!(err.to_string().contains("Add a mount"), "{err}");
        assert!(runtime.piped_commands().is_empty());
        assert_eq!(provider.calls(), 0);
    }

    #[tokio::test]
    async fn a_worktree_with_no_container_anywhere_names_the_main_checkout() {
        let (main, config_path) = workspace_with_config();
        let root = main.path().canonicalize().unwrap();
        let elsewhere = TempDir::new().unwrap();
        worktree_of(&root, elsewhere.path());
        let runtime = ExecFakeRuntime::without_a_container(&root, &config_path);

        let err = workdir_from(elsewhere.path(), &runtime).await.unwrap_err();

        assert!(err.to_string().contains(root.to_str().unwrap()), "{err}");
    }

    #[tokio::test]
    async fn a_worktrees_own_container_wins_over_the_main_checkouts() {
        let (main, main_config) = workspace_with_config();
        let root = main.path().canonicalize().unwrap();
        let elsewhere = TempDir::new().unwrap();
        let own_config = worktree_of(&root, elsewhere.path());
        let runtime = ExecFakeRuntime::running_for(&root, &main_config)
            .also_running_for(elsewhere.path(), &own_config);

        let workdir = workdir_from(elsewhere.path(), &runtime).await.unwrap();

        assert_eq!(workdir.as_deref(), Some("/own"));
    }

    #[tokio::test]
    async fn a_worktree_session_reads_the_up_store_under_the_main_checkouts_key() {
        let (main, config_path) = workspace_with_secrets(&secrets_json(&[("TOKEN", "up")]));
        let root = main.path().canonicalize().unwrap();
        let elsewhere = TempDir::new().unwrap();
        worktree_of(&root, elsewhere.path());
        let runtime =
            ExecFakeRuntime::running_for(&root, &config_path).storing(&[("TOKEN", "from-store")]);

        workdir_from(elsewhere.path(), &runtime).await.unwrap();

        let reads = runtime.store_reads();
        let expected = crate::util::naming::workspace_hash(&root);
        assert_eq!(up_store_key(&reads[0].0), Some(expected));
        assert_eq!(
            runtime.piped_commands()[0].3,
            vec![pair("TOKEN", "from-store")]
        );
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

    /// Nothing about an `exec` secret is remembered between invocations except
    /// the fallback's saved copy, which only serves when `op` fails. That is
    /// what lets a rotated one reach the next command without a recreate.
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

    const OP_REF: &str = "vault-sentinel/item/field";

    fn op_token_secrets() -> String {
        format!(
            r#"{{"version":1,"secrets":{{"TOKEN":{{"provider":"op","ref":"{OP_REF}","resolve":"exec"}}}}}}"#
        )
    }

    fn op_token_key() -> crate::devcontainer::secrets::fallback::FallbackKey {
        let token =
            crate::devcontainer::secrets::reference::SecretRef::new("TOKEN", "op", OP_REF).unwrap();
        crate::devcontainer::secrets::fallback::fallback_key(&token)
    }

    fn op_registry(
        workspace: &Path,
        provider: FakeProvider,
        store: &crate::devcontainer::secrets::fallback::FakeFallbackStore,
    ) -> ProviderRegistry {
        registry_with(workspace, provider.named("op").supporting_fallback())
            .with_fallback(Box::new(store.clone()))
    }

    async fn run_with_op(workspace: &Path, runtime: &ExecFakeRuntime, registry: &ProviderRegistry) {
        run_with_runtime(
            workspace,
            runtime,
            PLAIN,
            &words(&["cargo", "test"]),
            registry,
            &DevHome::at(workspace.join("dev-home")),
            silent_stdio(),
        )
        .await
        .expect("dev exec should run the command");
    }

    #[tokio::test]
    async fn an_exec_op_secret_falls_back_when_op_is_down() {
        use crate::devcontainer::secrets::fallback::FakeFallbackStore;
        let (workspace, config_path) = workspace_with_secrets(&op_token_secrets());
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let store =
            FakeFallbackStore::new().with_saved(op_token_key(), "saved-sentinel", 1_782_000_000);
        let registry = op_registry(
            workspace.path(),
            FakeProvider::unavailable("op is not signed in"),
            &store,
        );

        run_with_op(workspace.path(), &runtime, &registry).await;

        assert_eq!(
            runtime.piped_commands()[0].3,
            vec![pair("TOKEN", "saved-sentinel")]
        );
    }

    #[tokio::test]
    async fn an_exec_op_secret_that_resolves_is_saved() {
        use crate::devcontainer::secrets::fallback::FakeFallbackStore;
        let (workspace, config_path) = workspace_with_secrets(&op_token_secrets());
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path);
        let store = FakeFallbackStore::new();
        let registry = op_registry(
            workspace.path(),
            FakeProvider::answering(&[("TOKEN", "live-sentinel")]),
            &store,
        );

        run_with_op(workspace.path(), &runtime, &registry).await;

        let saved = store.saved();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[&op_token_key()].value.expose(), "live-sentinel");
    }

    #[tokio::test]
    async fn exec_fallback_warning_is_written() {
        use crate::devcontainer::secrets::fallback::FakeFallbackStore;
        let (workspace, config_path) = workspace_with_secrets(&op_token_secrets());
        let store =
            FakeFallbackStore::new().with_saved(op_token_key(), "saved-sentinel", 1_782_000_000);
        let registry = op_registry(
            workspace.path(),
            FakeProvider::unavailable("op is not signed in"),
            &store,
        );
        let secrets = crate::devcontainer::secrets::validate::validate_secrets_for_config(
            &DevHome::at(workspace.path().join("dev-home")),
            &config_path,
            &VariableContext::with_default_folder(workspace.path(), None),
            false,
            &registry,
        )
        .unwrap();

        let mut out = Vec::new();
        let values = super::resolve_exec_values_to(&registry, &secrets, &mut out)
            .await
            .unwrap();

        assert_eq!(values[0].1.expose(), "saved-sentinel");
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("Warning: "), "{text}");
        assert!(text.contains("`TOKEN`"), "{text}");
        assert!(
            text.contains(
                &crate::devcontainer::secrets::fallback_use::format_local_time(1_782_000_000)
            ),
            "{text}"
        );
        assert!(text.contains("op is not signed in"), "{text}");
        assert!(!text.contains("saved-sentinel"), "{text}");
        assert!(!text.contains("vault-sentinel"), "{text}");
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
            &mut Vec::new(),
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
            &mut Vec::new(),
        ))
        .await;

        assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGTERM));
        assert_eq!(
            started.elapsed(),
            SIGNAL_AT + crate::session::RELEASE_BUDGET
        );
    }

    /// Attend one `yes` through `io`, as this process, with the warnings the
    /// attending printed collected in `warned`.
    async fn attend(
        runtime: &ExecFakeRuntime,
        io: ExecIo,
        probe: ShellProbe,
        signals: ScriptedSignals,
        warned: &mut Vec<u8>,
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
        attend_command(&target, &words(&["yes"]), probe, io, signals, warned).await
    }

    async fn attend_piped(
        runtime: &ExecFakeRuntime,
        stdout: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
        probe: ShellProbe,
        signals: ScriptedSignals,
        warned: &mut Vec<u8>,
    ) -> Result<Outcome, DevError> {
        let io = ExecIo::Piped(PipedStdio {
            stdin: None,
            stdout,
            stderr: Box::new(tokio::io::sink()),
            unrecorded: None,
        });
        attend(runtime, io, probe, signals, warned).await
    }

    async fn attend_tty(
        runtime: &ExecFakeRuntime,
        probe: ShellProbe,
        signals: ScriptedSignals,
        warned: &mut Vec<u8>,
    ) -> Result<Outcome, DevError> {
        attend(runtime, ExecIo::RawTty(None), probe, signals, warned).await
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
            &mut Vec::new(),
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

        let mut warned = Vec::new();

        let ended = attend_piped(
            &runtime,
            Box::new(tokio::io::sink()),
            ShellProbe::Missing,
            signals,
            &mut warned,
        )
        .await;

        assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGTERM));
        assert!(!runtime.tried_a_release());
        assert_eq!(warned, note());
    }

    /// Only a run with no session to hang up is handed a stop; a stop would
    /// skip a recorded session's traps.
    #[tokio::test]
    async fn only_a_shell_less_run_hands_the_runtime_a_stop() {
        let (workspace, config_path) = workspace_with_config();
        for (options, stdio) in [
            (PLAIN, silent_stdio as fn() -> CallerIo),
            (TTY, silent_terminal),
        ] {
            let recorded = ExecFakeRuntime::running_for(workspace.path(), &config_path);
            let shell_less =
                ExecFakeRuntime::running_for(workspace.path(), &config_path).without_a_shell();

            run_cargo_test(workspace.path(), &recorded, options, stdio())
                .await
                .unwrap();
            run_cargo_test(workspace.path(), &shell_less, options, stdio())
                .await
                .unwrap();

            assert_eq!(recorded.unrecorded_runs(), vec![false]);
            assert_eq!(shell_less.unrecorded_runs(), vec![true]);
        }
    }

    #[tokio::test]
    async fn a_shell_less_tty_whose_reader_went_away_exits_141() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .without_a_shell()
            .failing_the_tty_with(|| DevError::HostOutputClosed(broken_pipe()));

        let result = run_cargo_test(workspace.path(), &runtime, TTY, silent_terminal()).await;

        assert_eq!(result.as_ref().ok(), Some(&141), "{result:?}");
        assert!(!runtime.tried_a_release());
    }

    fn note() -> Vec<u8> {
        format!("{LEFT_RUNNING_NOTE}\n").into_bytes()
    }

    const ZERO: std::time::Duration = std::time::Duration::ZERO;
    const SIGNAL_AT: std::time::Duration = std::time::Duration::from_secs(1);

    fn shell_less_holding() -> (TempDir, ExecFakeRuntime) {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .without_a_shell()
            .holding_until(Arc::new(Notify::new()));
        (workspace, runtime)
    }

    #[tokio::test]
    async fn a_signal_asks_a_stopping_runtime_to_stop_with_that_signal() {
        for (tty, signal) in [(false, libc::SIGINT), (true, libc::SIGHUP)] {
            let (_workspace, runtime) = shell_less_holding();
            let runtime = runtime.stopping_when_asked();
            let signals = ScriptedSignals::after(&[(ZERO, signal)]);
            let mut warned = Vec::new();

            let ended = attend_either_way(
                &runtime,
                tty,
                ShellProbe::Missing,
                sink(),
                signals,
                &mut warned,
            )
            .await;

            assert_eq!(ended.unwrap(), Outcome::Signalled(signal));
            assert_eq!(runtime.stops_requested(), vec![signal]);
            assert!(warned.is_empty(), "{}", String::from_utf8_lossy(&warned));
            assert!(!runtime.tried_a_release());
        }
    }

    /// `stdout` is where a piped run's output goes; a TTY run has none.
    async fn attend_either_way(
        runtime: &ExecFakeRuntime,
        tty: bool,
        probe: ShellProbe,
        stdout: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
        signals: ScriptedSignals,
        warned: &mut Vec<u8>,
    ) -> Result<Outcome, DevError> {
        if tty {
            attend_tty(runtime, probe, signals, warned).await
        } else {
            attend_piped(runtime, stdout, probe, signals, warned).await
        }
    }

    fn sink() -> Box<dyn tokio::io::AsyncWrite + Send + Unpin> {
        Box::new(tokio::io::sink())
    }

    /// A stdout whose reader went away.
    fn closed_stdout() -> Box<dyn tokio::io::AsyncWrite + Send + Unpin> {
        let (stdout, reader) = capture();
        drop(reader);
        stdout
    }

    /// Attend a shell-less run with no signal.
    async fn attend_shell_less(
        runtime: &ExecFakeRuntime,
        tty: bool,
        stdout: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
        warned: &mut Vec<u8>,
    ) -> Result<Outcome, DevError> {
        let signals = ScriptedSignals::after(&[]);
        attend_either_way(runtime, tty, ShellProbe::Missing, stdout, signals, warned).await
    }

    #[tokio::test(start_paused = true)]
    async fn a_runtime_that_cannot_stop_is_given_up_on_at_once_with_the_note() {
        for tty in [false, true] {
            let (_workspace, runtime) = shell_less_holding();
            let signals = ScriptedSignals::after(&[(SIGNAL_AT, libc::SIGTERM)]);
            let started = tokio::time::Instant::now();
            let mut warned = Vec::new();

            let ended = bounded_by_twice_the_budget(attend_either_way(
                &runtime,
                tty,
                ShellProbe::Missing,
                sink(),
                signals,
                &mut warned,
            ))
            .await;

            assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGTERM));
            assert_eq!(started.elapsed(), SIGNAL_AT);
            assert_eq!(warned, note());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_a_stop_is_bounded() {
        for tty in [false, true] {
            let (_workspace, runtime) = shell_less_holding();
            let runtime = runtime.never_stopping();
            let signals = ScriptedSignals::after(&[(SIGNAL_AT, libc::SIGTERM)]);
            let started = tokio::time::Instant::now();
            let mut warned = Vec::new();

            let ended = bounded_by_twice_the_budget(attend_either_way(
                &runtime,
                tty,
                ShellProbe::Missing,
                sink(),
                signals,
                &mut warned,
            ))
            .await;

            assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGTERM));
            assert_eq!(
                started.elapsed(),
                SIGNAL_AT + crate::session::RELEASE_BUDGET
            );
            assert_eq!(runtime.stops_requested(), vec![libc::SIGTERM]);
            assert_eq!(warned, note());
        }
    }

    /// The command exited on its own while exec waited for the stop, and the
    /// runtime confirmed the exit it saw, so it is not left running.
    #[tokio::test(start_paused = true)]
    async fn a_run_that_ends_during_the_wait_for_a_stop_gets_no_note() {
        const EXITS_AT: std::time::Duration = std::time::Duration::from_secs(2);
        for tty in [false, true] {
            let (workspace, config_path) = workspace_with_config();
            let release = Arc::new(Notify::new());
            let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
                .without_a_shell()
                .holding_until(release.clone())
                .ignoring_a_stop();
            let signals = ScriptedSignals::after(&[(SIGNAL_AT, libc::SIGTERM)]);
            let started = tokio::time::Instant::now();
            let exits = tokio::spawn(async move {
                tokio::time::sleep(EXITS_AT).await;
                release.notify_one();
            });
            let mut warned = Vec::new();

            let ended = bounded_by_twice_the_budget(attend_either_way(
                &runtime,
                tty,
                ShellProbe::Missing,
                sink(),
                signals,
                &mut warned,
            ))
            .await;

            exits.await.unwrap();
            assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGTERM));
            assert_eq!(started.elapsed(), EXITS_AT);
            assert_eq!(runtime.stops_requested(), vec![libc::SIGTERM]);
            assert!(warned.is_empty(), "{}", String::from_utf8_lossy(&warned));
        }
    }

    /// A run that resolves `Ok` after a signal, with nothing confirmed, is not
    /// known to have stopped: the shape of the result is no evidence.
    #[tokio::test(start_paused = true)]
    async fn an_unconfirmed_ok_ending_after_a_signal_still_prints_the_note() {
        for tty in [false, true] {
            let (_workspace, runtime) = shell_less_holding();
            let runtime = runtime.killing_without_seeing_the_exit();
            let signals = ScriptedSignals::after(&[(SIGNAL_AT, libc::SIGTERM)]);
            let mut warned = Vec::new();

            let ended = bounded_by_twice_the_budget(attend_either_way(
                &runtime,
                tty,
                ShellProbe::Missing,
                sink(),
                signals,
                &mut warned,
            ))
            .await;

            assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGTERM));
            assert_eq!(runtime.stops_requested(), vec![libc::SIGTERM]);
            assert_eq!(warned, note());
        }
    }

    /// Signal a held shell-less run whose fake `resolve` makes it end, without
    /// a confirmation, during the wait for its stop. Returns what was warned.
    async fn warned_when_resolving_during_the_wait(
        resolve: fn(ExecFakeRuntime) -> ExecFakeRuntime,
        tty: bool,
    ) -> Vec<u8> {
        let (_workspace, runtime) = shell_less_holding();
        let runtime = resolve(runtime);
        let signals = ScriptedSignals::after(&[(SIGNAL_AT, libc::SIGTERM)]);
        let mut warned = Vec::new();

        let ended = bounded_by_twice_the_budget(attend_either_way(
            &runtime,
            tty,
            ShellProbe::Missing,
            sink(),
            signals,
            &mut warned,
        ))
        .await;

        assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGTERM));
        assert_eq!(runtime.stops_requested(), vec![libc::SIGTERM]);
        warned
    }

    /// A signal during start-up, and then the start fails: the command never
    /// ran, so there is nothing that may still be running to warn about.
    #[tokio::test(start_paused = true)]
    async fn a_start_that_fails_during_the_wait_for_a_stop_gets_no_note() {
        for tty in [false, true] {
            let resolve = ExecFakeRuntime::failing_to_start_after_a_stop;
            let warned = warned_when_resolving_during_the_wait(resolve, tty).await;
            assert!(warned.is_empty(), "{}", String::from_utf8_lossy(&warned));
        }
    }

    /// Only a start that failed is read from the result: a failure after the
    /// start, unconfirmed, may have left the command running.
    #[tokio::test(start_paused = true)]
    async fn a_failure_after_the_start_during_the_wait_for_a_stop_gets_the_note() {
        for tty in [false, true] {
            let resolve = ExecFakeRuntime::failing_after_the_start_on_a_stop;
            let warned = warned_when_resolving_during_the_wait(resolve, tty).await;
            assert_eq!(warned, note());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_signal_ends_the_wait_for_a_stop_at_once() {
        const SECOND_AT: std::time::Duration = std::time::Duration::from_secs(2);
        for tty in [false, true] {
            let (_workspace, runtime) = shell_less_holding();
            let runtime = runtime.never_stopping();
            let signals =
                ScriptedSignals::after(&[(SIGNAL_AT, libc::SIGINT), (SECOND_AT, libc::SIGTERM)]);
            let started = tokio::time::Instant::now();
            let mut warned = Vec::new();

            let ended = bounded_by_twice_the_budget(attend_either_way(
                &runtime,
                tty,
                ShellProbe::Missing,
                sink(),
                signals,
                &mut warned,
            ))
            .await;

            assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGINT));
            assert_eq!(started.elapsed(), SECOND_AT);
            assert_eq!(warned, note());
        }
    }

    async fn reader_gone(runtime: &ExecFakeRuntime, tty: bool, warned: &mut Vec<u8>) -> Outcome {
        let ended = attend_shell_less(runtime, tty, closed_stdout(), warned).await;
        ended.unwrap()
    }

    async fn dev_failed(
        runtime: &ExecFakeRuntime,
        tty: bool,
        warned: &mut Vec<u8>,
    ) -> Result<Outcome, DevError> {
        let stdout = Box::new(crate::runtime::fake_daemon::FailingWrites(
            std::io::ErrorKind::StorageFull,
        ));
        attend_shell_less(runtime, tty, stdout, warned).await
    }

    /// A shell-less runtime whose TTY fails with `tty_failure`, or whose piped
    /// run prints a line for the caller's stdout to fail on.
    fn shell_less_failing(
        workspace: &Path,
        config_path: &Path,
        tty: bool,
        tty_failure: fn() -> DevError,
    ) -> ExecFakeRuntime {
        let runtime = ExecFakeRuntime::running_for(workspace, config_path).without_a_shell();
        if tty {
            runtime.failing_the_tty_with(tty_failure)
        } else {
            runtime.printing(b"y\n", b"", 0)
        }
    }

    fn reader_went_away() -> DevError {
        DevError::HostOutputClosed(broken_pipe())
    }

    fn dev_io_failure() -> DevError {
        DevError::Io(broken_pipe())
    }

    #[tokio::test]
    async fn a_reader_gone_run_the_runtime_did_not_stop_prints_the_note() {
        let (workspace, config_path) = workspace_with_config();
        for tty in [false, true] {
            let runtime = shell_less_failing(workspace.path(), &config_path, tty, reader_went_away);
            let mut warned = Vec::new();

            let outcome = reader_gone(&runtime, tty, &mut warned).await;

            assert_eq!(outcome, Outcome::OutputClosed);
            assert_eq!(warned, note());
            assert!(!runtime.tried_a_release());
        }
    }

    #[tokio::test]
    async fn a_dev_failure_the_runtime_did_not_stop_prints_the_note() {
        let (workspace, config_path) = workspace_with_config();
        for tty in [false, true] {
            let runtime = shell_less_failing(workspace.path(), &config_path, tty, dev_io_failure);
            let mut warned = Vec::new();

            let ended = dev_failed(&runtime, tty, &mut warned).await;

            assert!(matches!(ended, Err(DevError::Io(_))), "{ended:?}");
            assert_eq!(warned, note());
            assert!(!runtime.tried_a_release());
        }
    }

    #[tokio::test]
    async fn a_run_the_runtime_stopped_itself_prints_no_note() {
        let (workspace, config_path) = workspace_with_config();
        for tty in [false, true] {
            let runtime = shell_less_failing(workspace.path(), &config_path, tty, reader_went_away)
                .stopping_itself_when_it_fails();
            let mut warned = Vec::new();
            let outcome = reader_gone(&runtime, tty, &mut warned).await;
            assert_eq!(outcome, Outcome::OutputClosed);
            assert!(warned.is_empty(), "{}", String::from_utf8_lossy(&warned));

            let runtime = shell_less_failing(workspace.path(), &config_path, tty, dev_io_failure)
                .stopping_itself_when_it_fails();
            let mut warned = Vec::new();
            let ended = dev_failed(&runtime, tty, &mut warned).await;
            assert!(matches!(ended, Err(DevError::Io(_))), "{ended:?}");
            assert!(warned.is_empty(), "{}", String::from_utf8_lossy(&warned));
        }
    }

    #[tokio::test]
    async fn a_shell_less_run_that_exits_prints_nothing_and_is_never_asked_to_stop() {
        let (workspace, config_path) = workspace_with_config();
        for tty in [false, true] {
            let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
                .without_a_shell()
                .stopping_when_asked()
                .printing(b"", b"", 3);
            let mut warned = Vec::new();

            let ended = attend_shell_less(&runtime, tty, sink(), &mut warned).await;

            assert_eq!(ended.unwrap(), Outcome::Finished(3));
            assert!(warned.is_empty());
            assert!(runtime.stops_requested().is_empty());
        }
    }

    #[tokio::test]
    async fn a_recorded_run_is_never_handed_a_stop() {
        let (workspace, config_path) = workspace_with_config();
        for tty in [false, true] {
            let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
                .stopping_when_asked()
                .holding_until(Arc::new(Notify::new()))
                .recording_its_session();
            let signals = ScriptedSignals::after(&[(ZERO, libc::SIGTERM)]);
            let mut warned = Vec::new();

            let ended = attend_either_way(
                &runtime,
                tty,
                ShellProbe::Present,
                sink(),
                signals,
                &mut warned,
            )
            .await;

            assert_eq!(ended.unwrap(), Outcome::Signalled(libc::SIGTERM));
            assert!(runtime.stops_requested().is_empty());
            assert!(runtime.hung_up_the_recorded_session());
            assert!(warned.is_empty());
            assert_eq!(runtime.unrecorded_runs(), vec![false]);
        }
    }

    #[tokio::test]
    async fn a_recorded_run_whose_reader_went_away_prints_no_note() {
        let (workspace, config_path) = workspace_with_config();
        for tty in [false, true] {
            let runtime = if tty {
                ExecFakeRuntime::running_for(workspace.path(), &config_path)
                    .failing_the_tty_with(|| DevError::HostOutputClosed(broken_pipe()))
            } else {
                ExecFakeRuntime::running_for(workspace.path(), &config_path)
                    .printing(b"y\n", b"", 0)
            };
            let mut warned = Vec::new();
            let signals = ScriptedSignals::after(&[]);
            let outcome = attend_either_way(
                &runtime,
                tty,
                ShellProbe::Present,
                closed_stdout(),
                signals,
                &mut warned,
            )
            .await;

            assert_eq!(outcome.unwrap(), Outcome::OutputClosed);
            assert!(warned.is_empty());
        }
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
            assert!(!runtime.tried_a_release());
            let execs = runtime.piped_commands();
            assert_eq!(execs.len(), 1, "interactive: {}", options.interactive);
            assert_eq!(execs[0].0[0], "/bin/sh");
        }
    }

    const REFUSED_BEFORE_THE_START: &str = "exec refused before the start";

    #[tokio::test]
    async fn a_run_refused_before_its_start_exits_125_without_a_release() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .recording_its_session()
            .refusing_before_the_start();

        let result = run_cargo_test(workspace.path(), &runtime, PLAIN, silent_stdio()).await;

        let printed = format!("{:?}", result.as_ref().expect_err("a dev failure"));
        let bare = format!(
            "{:?}",
            anyhow::Error::from(DevError::Runtime(REFUSED_BEFORE_THE_START.into()))
        );
        assert_eq!(printed, bare);
        assert_eq!(exit_status(result), 125);
        assert!(!runtime.tried_a_release());
    }

    #[tokio::test]
    async fn a_tty_refused_before_its_start_is_not_released() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .recording_its_session()
            .failing_the_tty_with(|| {
                DevError::not_started(DevError::Runtime(REFUSED_BEFORE_THE_START.into()))
            });

        let result = run_cargo_test(workspace.path(), &runtime, TTY, silent_terminal()).await;

        assert_eq!(exit_status(result), 125);
        assert!(!runtime.tried_a_release());
    }

    #[tokio::test]
    async fn a_run_that_failed_after_its_start_is_still_released() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .recording_its_session()
            .refusing_the_exec();

        let result = run_cargo_test(workspace.path(), &runtime, PLAIN, silent_stdio()).await;

        assert_eq!(exit_status(result), 125);
        assert!(runtime.hung_up_the_recorded_session());
    }

    #[tokio::test]
    async fn a_shell_less_run_refused_before_its_start_gets_no_note() {
        let (workspace, config_path) = workspace_with_config();
        let runtime = ExecFakeRuntime::running_for(workspace.path(), &config_path)
            .without_a_shell()
            .refusing_before_the_start();
        let mut warned = Vec::new();

        let ended = attend_piped(
            &runtime,
            Box::new(tokio::io::sink()),
            ShellProbe::Missing,
            ScriptedSignals::after(&[]),
            &mut warned,
        )
        .await;

        assert!(ended.is_err(), "{ended:?}");
        assert!(warned.is_empty(), "{}", String::from_utf8_lossy(&warned));
        assert!(!runtime.tried_a_release());
        assert!(runtime.stops_requested().is_empty());
    }
}
