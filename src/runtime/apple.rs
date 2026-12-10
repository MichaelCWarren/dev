use std::collections::HashMap;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use apple_container::AppleContainerClient;
use apple_container::error::AppleContainerError;
use apple_container::models::{
    ContainerConfiguration, Empty, FSType, Filesystem, ImageDescription, ProcessConfiguration,
    PublishPort, Resources, RuntimeStatus, User, UserId, UserString,
};

use crate::devcontainer::secrets::SecretValue;
use crate::error::DevError;
use crate::runtime::paste_bridge;
use crate::runtime::piped::{forward_stdin, write_host_stdout};
use crate::runtime::stop::stop_signal_for;
use crate::runtime::terminal_relay::{
    HostTerminal, KeyHandling, Pty, RawModeGuard, RelayEnd, SessionPeer, StdinReader, UnitFut,
    drain_remaining_output, relay_terminal,
};
use crate::runtime::{
    AttachedExec, BoxFut, ContainerConfig, ContainerInfo, ContainerRuntime, ContainerState,
    ExecResult, ImageMetadata, PipedStdio, PortMapping, UnrecordedRun, WorkspaceMount,
    env_assignments,
};
use crate::util::process::watch_signal;

/// What a container's own processes run with.
///
/// Docker and Podman let an exec inherit both of these from the container.
/// Apple's daemon has no such inheritance — it runs an exec with exactly the
/// process configuration it is handed — so an exec that omits them runs with no
/// `PATH` and from `/`, and `postCreateCommand: "npm install"` fails with
/// command-not-found where docker succeeds.
#[derive(Debug, Clone, Default)]
struct ProcessDefaults {
    working_directory: String,
    environment: Vec<String>,
}

/// Apple Containers runtime using native XPC.
pub struct AppleRuntime {
    client: AppleContainerClient,
    /// What each container's processes run with, so repeated execs do not each
    /// pay for a daemon round trip. Populated directly when this process
    /// creates the container, and by one lookup otherwise.
    process_defaults: std::sync::Mutex<HashMap<String, ProcessDefaults>>,
}

impl AppleRuntime {
    pub fn connect() -> Result<Self, DevError> {
        let client = AppleContainerClient::connect()
            .map_err(|e| DevError::Runtime(format!("Apple Containers: {e}")))?;
        Ok(Self {
            client,
            process_defaults: std::sync::Mutex::new(HashMap::new()),
        })
    }

    fn remembered_defaults(&self, id: &str) -> Option<ProcessDefaults> {
        let cache = self
            .process_defaults
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.get(id).cloned()
    }

    fn remember_defaults(&self, id: &str, defaults: ProcessDefaults) {
        let mut cache = self
            .process_defaults
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.insert(id.to_string(), defaults);
    }

    pub async fn ping(&self) -> Result<(), DevError> {
        self.client
            .ping()
            .await
            .map_err(|e| DevError::Runtime(format!("Apple Containers ping failed: {e}")))?;
        Ok(())
    }

    /// Run a command in the container, capturing its output and exit code.
    async fn exec_impl(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[String],
    ) -> Result<ExecResult, DevError> {
        let defaults = self.container_process_defaults(id).await;
        let proc_config = exec_process_config(cmd, user, false, &defaults, workdir, env);
        run_captured_process(&self.client, id, &proc_config).await
    }

    async fn exec_piped_impl(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[String],
        stdio: PipedStdio,
    ) -> Result<i32, DevError> {
        let defaults = self.container_process_defaults(id).await;
        run_piped_exec(&self.client, id, &defaults, cmd, user, workdir, env, stdio).await
    }

    /// The environment and working directory the container's own processes use.
    ///
    /// Resolved at most once per container: `create_container` records what it
    /// configured, and any other invocation (`dev exec`, `dev shell`) reads it
    /// back from the daemon once. A lookup failure is reported and degrades to
    /// an empty environment in `/` for that command only — it is never cached,
    /// so a transient daemon error cannot pin the rest of the invocation to the
    /// wrong directory or strip `PATH` from every later command.
    async fn container_process_defaults(&self, id: &str) -> ProcessDefaults {
        if let Some(known) = self.remembered_defaults(id) {
            return known;
        }

        match self.client.get(id).await {
            Ok(snapshot) => {
                let init = snapshot.configuration.init_process;
                let defaults = ProcessDefaults {
                    working_directory: absolute_or_root([Some(init.working_directory.as_str())]),
                    environment: init.environment,
                };
                self.remember_defaults(id, defaults.clone());
                defaults
            }
            Err(e) => {
                eprintln!(
                    "Warning: could not read the process configuration of container '{id}' \
                     ({e}); running this command from / with no environment"
                );
                ProcessDefaults {
                    working_directory: "/".to_string(),
                    environment: Vec::new(),
                }
            }
        }
    }

    fn exec_interactive_with(
        &self,
        id: &str,
        cmd: &[String],
        exec: InteractiveExec,
    ) -> BoxFut<'_, i32> {
        let id = id.to_string();
        let cmd = cmd.to_vec();
        Box::pin(async move { self.exec_interactive_impl(&id, &cmd, exec).await })
    }

    /// Run a command against the caller's terminal and wait for it to exit.
    async fn exec_interactive_impl(
        &self,
        id: &str,
        cmd: &[String],
        exec: InteractiveExec,
    ) -> Result<i32, DevError> {
        // Resolved before raw mode: this can warn, and a raw terminal needs
        // CRLF to keep such output from staircasing.
        let defaults = self.container_process_defaults(id).await;
        let user = exec.user.as_deref();
        let workdir = exec.workdir.as_deref();
        let proc_config = exec_process_config(cmd, user, true, &defaults, workdir, &exec.env);

        // Opened before raw mode too, so an `openpty` failure prints on a
        // cooked terminal.
        let mut pty = Pty::open().map_err(DevError::not_started)?;
        let _raw_guard = RawModeGuard::enter().map_err(DevError::not_started)?;
        let process_id = next_process_id("exec-interactive");

        self.create_terminal_process(id, &process_id, &proc_config, &mut pty)
            .await?;

        // Registered before the start for the same reason a captured exec does
        // it: see `start_with_registered_exit_wait`.
        let (issued, on_the_wire) = tokio::sync::oneshot::channel();
        let exit_wait = self.client.wait_process_issuing(id, &process_id, issued);
        tokio::pin!(exit_wait);
        let target = InteractiveTarget {
            id,
            process_id: &process_id,
            user,
            defaults: &defaults,
            unrecorded: exec.unrecorded,
        };
        let mut stdin = None;
        let mut host = self
            .start_and_open_terminal(
                &target,
                &proc_config,
                &mut exit_wait,
                on_the_wire,
                &mut stdin,
            )
            .await?;

        // _raw_guard is dropped here, restoring the terminal.
        self.attend_interactive_process(target, exit_wait, &mut host, pty, exec.keys)
            .await
    }

    /// Start the process and open the caller's terminal to it. `stdin` is the
    /// caller's slot because the terminal borrows the reader it reads from.
    async fn start_and_open_terminal<'s, W>(
        &self,
        target: &InteractiveTarget<'_>,
        proc_config: &ProcessConfiguration,
        exit_wait: &mut std::pin::Pin<&mut W>,
        on_the_wire: tokio::sync::oneshot::Receiver<()>,
        stdin: &'s mut Option<StdinReader>,
    ) -> Result<HostTerminal<'s, tokio::io::Stdout>, DevError>
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        let stop = target.process_stop(&self.client);
        let run = target.unrecorded.as_ref();
        self.start_attended_process(&stop, run, proc_config, exit_wait, on_the_wire)
            .await?;
        let setup = StdinReader::spawn();
        let reader = stop.on_failed_setup(run, exit_wait.as_mut(), setup).await?;
        let setup = HostTerminal::for_process(stdin.insert(reader).chunks());
        stop.on_failed_setup(run, exit_wait.as_mut(), setup).await
    }

    /// Start the registered process. A failed start of an unrecorded run goes
    /// straight to SIGKILL with no wait: the process never ran, so a gentler
    /// signal has nothing to clean up, and the exit wait may already be spent
    /// and never answer.
    async fn start_attended_process<W>(
        &self,
        stop: &ProcessStop<'_>,
        unrecorded: Option<&UnrecordedRun>,
        proc_config: &ProcessConfiguration,
        exit_wait: &mut std::pin::Pin<&mut W>,
        on_the_wire: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<(), DevError>
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        let started = start_with_registered_exit_wait(
            "exec_interactive",
            &proc_config.executable,
            exit_wait,
            on_the_wire,
            self.client.start_process(stop.id, stop.process_id),
        )
        .await;
        let Err(e) = started else { return Ok(()) };
        stop.abandon(unrecorded, Abandoned::NeverStarted).await;
        Err(DevError::not_started(e))
    }

    /// Hand the pty's slave to the daemon as both the terminal's stdin and
    /// stdout descriptor, then drop this process's copy of it.
    ///
    /// The daemon's XPC call keeps its own copy of the slave open until the
    /// process exits; holding ours too would mean the master never sees that
    /// exit as EOF. Apple's daemon also rejects a separate stderr fd when
    /// `terminal=true`, so stderr stays `None` and arrives on the pty instead.
    async fn create_terminal_process(
        &self,
        id: &str,
        process_id: &str,
        proc_config: &ProcessConfiguration,
        pty: &mut Pty,
    ) -> Result<(), DevError> {
        let slave = pty
            .take_slave()
            .expect("the pty's slave is still held immediately after open");
        let slave_fd = slave.as_raw_fd();
        self.client
            .create_process(id, process_id, proc_config, slave_fd, slave_fd, None)
            .await
            .map_err(|e| {
                DevError::not_started(DevError::Runtime(format!("exec_interactive failed: {e}")))
            })?;
        drop(slave);
        Ok(())
    }

    /// Relay terminal bytes and forward signals until the process exits.
    ///
    /// `dev` owns the pty and copies bytes on it through `relay_terminal`, so
    /// the only other host-side work is relaying signals aimed at this CLI
    /// (the raw-mode terminal delivers Ctrl-C to the guest as a byte, not a
    /// host SIGINT).
    async fn attend_interactive_process<W>(
        &self,
        mut target: InteractiveTarget<'_>,
        mut wait: std::pin::Pin<&mut W>,
        host: &mut HostTerminal<'_, tokio::io::Stdout>,
        pty: Pty,
        keys: KeyHandling,
    ) -> Result<i32, DevError>
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        let stop = target.process_stop(&self.client);
        let run = target.unrecorded.as_ref();
        let watched = SignalPair::watch();
        let mut signals = stop.on_failed_setup(run, wait.as_mut(), watched).await?;
        let settled = self
            .relay_until_settled(&mut target, wait.as_mut(), host, pty, keys, &mut signals)
            .await;
        match settled {
            Settled::Finished(result) => result,
            Settled::RelayEnded(failure) => {
                if let Some(e) = failure {
                    eprint!("\r\nWarning: terminal relay ended: {e}\r\n");
                }
                self.stop_attending(&mut target, wait).await
            }
        }
    }

    /// Run the relay and the signal arms until one of them settles the session.
    ///
    /// Owns `pty` so that a relay-ends-first exit drops every local handle to
    /// the pty master (this handle plus the two `pty.master()` clones the relay
    /// holds) before the caller's `stop_attending` grace starts. The master fd
    /// is reference counted, so dropping only one holder would leave it open
    /// and give the guest neither EOF nor a hangup. The SIGTERM and unrecorded
    /// stop arms run their grace while the pty is still open.
    async fn relay_until_settled<W>(
        &self,
        target: &mut InteractiveTarget<'_>,
        mut wait: std::pin::Pin<&mut W>,
        host: &mut HostTerminal<'_, tokio::io::Stdout>,
        pty: Pty,
        keys: KeyHandling,
        signals: &mut SignalPair,
    ) -> Settled
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        let (id, process_id) = (target.id, target.process_id);
        let peer = target.peer(&self.client, &pty);
        // `relay_terminal` sends the initial resize itself and owns the
        // pty's input side, so no separate resize call is needed here.
        let relay = relay_terminal(host, pty.master(), pty.master(), &peer, keys);
        tokio::pin!(relay);

        loop {
            tokio::select! {
                exited = &mut wait => {
                    // The shell wrote its last line and exited in the same
                    // poll the relay would have read it in; that output
                    // must not be dropped along with the pty.
                    drain_remaining_output(&mut pty.master()).await;
                    return Settled::Finished(self.exit_of(target, exited).await);
                }
                // The process either already exited (the wait answers at
                // once) or has lost its terminal.
                relay_result = &mut relay => match relay_ended(relay_result, keys) {
                    RelayEnded::EndNow(failed) => {
                        let signal = stop_signal_for(&failed);
                        return self.stopped(target, signal, wait.as_mut(), failed).await;
                    }
                    RelayEnded::AwaitExit(failure) => return Settled::RelayEnded(failure),
                },
                signal = requested_stop(target.unrecorded.as_mut()) => {
                    let failed = stopped_by_signal("exec_interactive", signal);
                    return self.stopped(target, signal, wait.as_mut(), failed).await;
                }
                // Off when unrecorded: exec stops the run, under a bound this grace outlasts.
                _ = signals.interrupt.recv(), if target.unrecorded.is_none() => self.forward_signal(id, process_id, libc::SIGINT).await,
                // A SIGTERM aimed at `dev` must also end `dev`.
                _ = signals.terminate.recv(), if target.unrecorded.is_none() => {
                    return self.terminated(target, wait).await;
                }
            }
        }
    }

    /// Forward SIGTERM, then wait out the grace with the pty still open.
    async fn terminated<W>(
        &self,
        target: &mut InteractiveTarget<'_>,
        wait: std::pin::Pin<&mut W>,
    ) -> Settled
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        self.forward_signal(target.id, target.process_id, libc::SIGTERM)
            .await;
        Settled::Finished(self.stop_attending(target, wait).await)
    }

    /// [`ProcessStop::interactive_exit`] for `target`.
    async fn exit_of(
        &self,
        target: &InteractiveTarget<'_>,
        exited: Result<i32, AppleContainerError>,
    ) -> Result<i32, DevError> {
        let run = target.unrecorded.as_ref();
        let stop = target.process_stop(&self.client);
        stop.interactive_exit(run, exited).await
    }

    /// Stop the run if it is unrecorded (a recorded run is hung up by exec),
    /// then settle the session on `failed`.
    async fn stopped<W>(
        &self,
        target: &InteractiveTarget<'_>,
        signal: i32,
        wait: std::pin::Pin<&mut W>,
        failed: DevError,
    ) -> Settled
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        let run = target.unrecorded.as_ref();
        target
            .process_stop(&self.client)
            .stop(run, signal, Some(wait))
            .await;
        Settled::Finished(Err(failed))
    }

    /// Wait out a terminated process, then give up on it and return.
    ///
    /// `dev shell` must not outlive a SIGTERM sent to it: an interactive shell
    /// that ignores the signal (bash does) would otherwise leave the CLI
    /// killable only with SIGKILL, which skips `RawModeGuard`'s restore and
    /// leaves the user's terminal in raw mode. A supervisor or script stopping
    /// `dev shell` would simply hang. An unrecorded run still holds its stop
    /// contract here; see [`ProcessStop::unrecorded_grace`].
    async fn stop_attending<W>(
        &self,
        target: &mut InteractiveTarget<'_>,
        wait: std::pin::Pin<&mut W>,
    ) -> Result<i32, DevError>
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        let stop = target.process_stop(&self.client);
        if let Some(run) = target.unrecorded.as_mut() {
            return stop.unrecorded_grace(run, wait).await;
        }
        match tokio::time::timeout(TERMINATION_GRACE, wait).await {
            Ok(exited) => interactive_exit(exited),
            Err(_) => {
                let (id, process_id) = (target.id, target.process_id);
                self.forward_signal(id, process_id, libc::SIGKILL).await;
                Ok(KILLED_AFTER_THE_GRACE)
            }
        }
    }

    /// Best-effort relay of a host signal to the process inside the container.
    async fn forward_signal(&self, id: &str, process_id: &str, signal: i32) {
        if let Err(e) = self.client.kill_process(id, process_id, signal).await {
            eprint!("\r\nWarning: could not deliver signal {signal} to container: {e}\r\n");
        }
    }

    /// Search the Apple Container local image store for a reference.
    ///
    /// Returns the raw ImageDescription bytes if found, or None if the image
    /// is not present locally and must be pulled from a registry.
    async fn find_local_image(&self, reference: &str) -> Option<Vec<u8>> {
        match self.client.image_list().await {
            Ok(images) => {
                for img in &images {
                    if img.reference == reference {
                        return serde_json::to_vec(&img).ok();
                    }
                }
            }
            Err(e) => {
                eprintln!("Warning: could not list local images: {e}");
            }
        }
        None
    }
}

/// What an interactive session does once its relay ends before the process
/// is seen to exit.
#[derive(Debug)]
enum RelayEnded {
    /// A `dev exec -t` relay failed. Returned at once, with a recorded run
    /// left for the caller to hang up through its session, so the session's
    /// own traps run.
    EndNow(DevError),
    /// Wait for the process's own status, warning about the failure first if
    /// there was one. `dev shell` and a clean relay end go this way.
    AwaitExit(Option<DevError>),
}

fn relay_ended(relay_result: Result<RelayEnd, DevError>, keys: KeyHandling) -> RelayEnded {
    match (relay_result, keys) {
        (Err(e), KeyHandling::Raw) => RelayEnded::EndNow(e),
        (Err(e), _) => RelayEnded::AwaitExit(Some(e)),
        (Ok(_), _) => RelayEnded::AwaitExit(None),
    }
}

/// How `relay_until_settled` ended.
enum Settled {
    /// The result is final: the process exited, or a stop or SIGTERM arm
    /// already ran its course.
    Finished(Result<i32, DevError>),
    /// The relay ended first; the caller waits for the exit once the pty is gone.
    RelayEnded(Option<DevError>),
}

/// The host's SIGINT and SIGTERM, watched before anything is relayed.
struct SignalPair {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
}

impl SignalPair {
    fn watch() -> Result<Self, DevError> {
        use tokio::signal::unix::SignalKind;

        Ok(Self {
            interrupt: watch_signal(SignalKind::interrupt(), "SIGINT")
                .map_err(DevError::Runtime)?,
            terminate: watch_signal(SignalKind::terminate(), "SIGTERM")
                .map_err(DevError::Runtime)?,
        })
    }
}

fn stopped_by_signal(what: &str, signal: i32) -> DevError {
    DevError::Runtime(format!("{what} stopped by signal {signal}"))
}

fn interactive_exit(exited: Result<i32, AppleContainerError>) -> Result<i32, DevError> {
    exited.map_err(|e| DevError::Runtime(format!("exec_interactive wait failed: {e}")))
}

/// The [`SessionPeer`] a `dev shell` exec binds `relay_terminal` to: resize
/// keeps both the dev-owned pty and the guest's pty in sync, and `copy_in`
/// streams a paste's bytes into the container through a one-off, non-terminal
/// exec running as the session user.
///
/// Holds only borrows, because `AppleContainerClient` is not `Clone`.
struct AppleSessionPeer<'a> {
    client: &'a AppleContainerClient,
    container: &'a str,
    process_id: &'a str,
    pty: &'a Pty,
    user: Option<&'a str>,
    defaults: &'a ProcessDefaults,
}

/// Which process an interactive session is attending, and what its peer needs
/// to reach it. Bundled because these travel together into
/// `AppleSessionPeer`, which cannot be built before the pty it borrows.
struct InteractiveTarget<'a> {
    id: &'a str,
    process_id: &'a str,
    user: Option<&'a str>,
    defaults: &'a ProcessDefaults,
    unrecorded: Option<UnrecordedRun>,
}

impl<'a> InteractiveTarget<'a> {
    /// Borrows nothing from `self`, so `unrecorded` stays free to mutate.
    fn peer<'p>(&self, client: &'p AppleContainerClient, pty: &'p Pty) -> AppleSessionPeer<'p>
    where
        'a: 'p,
    {
        AppleSessionPeer {
            client,
            container: self.id,
            process_id: self.process_id,
            pty,
            user: self.user,
            defaults: self.defaults,
        }
    }

    /// Stops run inline in the run's own future: the client is not `Clone`,
    /// so no spawned task or `Drop` impl can reach it.
    fn process_stop<'p>(&self, client: &'p AppleContainerClient) -> ProcessStop<'p>
    where
        'a: 'p,
    {
        ProcessStop {
            daemon: client,
            id: self.id,
            process_id: self.process_id,
            warn: &warn_on_raw_terminal,
        }
    }
}

/// What an interactive exec runs as, and how its terminal is handled.
struct InteractiveExec {
    user: Option<String>,
    workdir: Option<String>,
    env: Vec<String>,
    keys: KeyHandling,
    unrecorded: Option<UnrecordedRun>,
}

impl InteractiveExec {
    fn new(
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[(String, SecretValue)],
        keys: KeyHandling,
        unrecorded: Option<UnrecordedRun>,
    ) -> Self {
        Self {
            user: user.map(str::to_string),
            workdir: workdir.map(str::to_string),
            env: env_assignments(env),
            keys,
            unrecorded,
        }
    }
}

impl SessionPeer for AppleSessionPeer<'_> {
    fn resize(&self, cols: u16, rows: u16) -> UnitFut<'_> {
        Box::pin(resize_terminal(
            self.client,
            self.container,
            self.process_id,
            self.pty,
            cols,
            rows,
        ))
    }

    fn copy_in<'a>(&'a self, bytes: Vec<u8>, target: &'a str) -> BoxFut<'a, ()> {
        Box::pin(async move {
            let proc_config = exec_process_config(
                &paste_bridge::receive_file_command(target),
                self.user,
                false,
                self.defaults,
                None,
                &[],
            );
            let result =
                run_captured_process_with_input(self.client, self.container, &proc_config, bytes)
                    .await?;
            match result.exit_code {
                0 => Ok(()),
                code => Err(DevError::Runtime(format!(
                    "exit {code}: {}",
                    result.stderr.trim()
                ))),
            }
        })
    }
}

/// Set the dev-owned pty's window size and ask the daemon to match it on the
/// guest side. Both are best-effort: a resize failure does not end the
/// session.
async fn resize_terminal(
    client: &AppleContainerClient,
    id: &str,
    process_id: &str,
    pty: &Pty,
    cols: u16,
    rows: u16,
) {
    let _ = pty.resize(cols, rows);
    if let Err(e) = client.resize_process(id, process_id, cols, rows).await {
        // Written with CRLF: the terminal is in raw mode here.
        eprint!("\r\nWarning: could not resize container terminal: {e}\r\n");
    }
}

/// Return the path to the OCI config cache directory.
fn oci_config_cache_dir() -> std::path::PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp"))
        .join("devcontainer")
        .join("oci-configs")
}

/// Cache key for an image reference (SHA-256 of normalized ref).
fn cache_key(reference: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(reference.as_bytes());
    hex::encode(hasher.finalize())
}

/// Cached OCI image config fields we care about.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct CachedImageConfig {
    env: Vec<String>,
    user: Option<String>,
    working_dir: Option<String>,
}

/// Read cached OCI image config for a reference, if present.
fn read_cached_config(reference: &str) -> Option<CachedImageConfig> {
    let path = oci_config_cache_dir()
        .join(cache_key(reference))
        .with_extension("json");
    let data = std::fs::read(&path).ok()?;
    serde_json::from_slice(&data).ok()
}

/// Write cached OCI image config for a reference.
fn write_cached_config(reference: &str, config: &CachedImageConfig) -> Result<(), DevError> {
    let dir = oci_config_cache_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| DevError::Runtime(format!("create cache dir: {e}")))?;
    let path = dir.join(cache_key(reference)).with_extension("json");
    let data = serde_json::to_vec(config)
        .map_err(|e| DevError::Runtime(format!("serialize cache: {e}")))?;
    std::fs::write(&path, &data).map_err(|e| DevError::Runtime(format!("write cache: {e}")))?;
    Ok(())
}

/// Platform resolver that chooses the first linux/arm64 variant from an image index.
fn linux_arm64_resolver(manifests: &[oci_client::manifest::ImageIndexEntry]) -> Option<String> {
    manifests
        .iter()
        .find(|entry| {
            entry
                .platform
                .as_ref()
                .is_some_and(|platform| platform.os == "linux" && platform.architecture == "arm64")
        })
        .map(|entry| entry.digest.clone())
}

/// Fetch the OCI image config from a registry and cache it locally.
///
/// Uses `oci_client` to authenticate, pull the manifest, then pull the
/// config blob described by `manifest.config.digest`.  The parsed
/// `env`, `user`, and `working_dir` fields are stored in
/// `~/.cache/devcontainer/oci-configs/` for later use by
/// `to_apple_config`.
async fn fetch_and_cache_oci_config(reference: &str) -> Result<CachedImageConfig, DevError> {
    let oci_ref: oci_client::Reference =
        reference.parse().map_err(|e: oci_client::ParseError| {
            DevError::Runtime(format!("invalid image ref: {e}"))
        })?;

    let client = oci_client::Client::new(oci_client::client::ClientConfig {
        platform_resolver: Some(Box::new(linux_arm64_resolver)),
        ..Default::default()
    });
    let auth = oci_client::secrets::RegistryAuth::Anonymous;
    client
        .auth(&oci_ref, &auth, oci_client::RegistryOperation::Pull)
        .await
        .map_err(|e| DevError::Runtime(format!("registry auth failed: {e}")))?;

    let (manifest, _digest) = client
        .pull_image_manifest(&oci_ref, &auth)
        .await
        .map_err(|e| DevError::Runtime(format!("pull manifest for {reference}: {e}")))?;

    let mut config_data = Vec::new();
    client
        .pull_blob(&oci_ref, manifest.config.digest.as_str(), &mut config_data)
        .await
        .map_err(|e| DevError::Runtime(format!("pull config blob for {reference}: {e}")))?;

    let config_json: serde_json::Value = serde_json::from_slice(&config_data)
        .map_err(|e| DevError::Runtime(format!("parse image config JSON: {e}")))?;

    let cached = CachedImageConfig::from_oci_config(&config_json);
    if let Err(e) = write_cached_config(reference, &cached) {
        eprintln!("Warning: failed to cache OCI config: {e}");
    }
    Ok(cached)
}

impl CachedImageConfig {
    /// Read the runtime fields out of an OCI image config document.
    fn from_oci_config(config_json: &serde_json::Value) -> Self {
        let section = config_json.get("config");
        let string_field = |name: &str| {
            section
                .and_then(|c| c.get(name))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };

        Self {
            env: section
                .and_then(|c| c.get("Env"))
                .and_then(|e| e.as_array())
                .map(|entries| {
                    entries
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            user: string_field("User"),
            working_dir: string_field("WorkingDir"),
        }
    }
}

/// Read an image's config from the daemon's own content store.
///
/// An image `dev` just built has no registry to query, and for a pulled image
/// the local blob is the exact config the container will run with, so this is
/// both the only source in one case and the more accurate one in the other.
fn read_local_image_config(image: &ImageDescription) -> Option<CachedImageConfig> {
    // Apple Containers runs Linux guests on Apple silicon only, matching the
    // platform every other request in this runtime asks for.
    let config_json =
        apple_container::content::read_image_config(&image.descriptor.digest, "linux", "arm64")?;
    Some(CachedImageConfig::from_oci_config(&config_json))
}

/// Serial number making every exec process identifier unique within this process.
static EXEC_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Build a process identifier that is unique per exec call.
///
/// The daemon keys processes by this identifier within a container, so two
/// execs sharing one identifier collide. `dev up` runs lifecycle hooks
/// concurrently, so a host-PID-only identifier is not enough.
fn next_process_id(prefix: &str) -> String {
    let seq = EXEC_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{seq}", std::process::id())
}

/// Map a devcontainer user spec onto Apple's process user model.
///
/// `remoteUser` is normally a name (`vscode`), which only `User::Raw` can
/// carry — the daemon resolves it against the image's `/etc/passwd`. Numeric
/// `uid` and `uid:gid` specs map onto `User::Id`.
fn to_apple_user(user: Option<&str>) -> User {
    let Some(spec) = user.map(str::trim).filter(|u| !u.is_empty()) else {
        return User::Id {
            id: UserId { uid: 0, gid: 0 },
        };
    };
    match parse_numeric_user(spec) {
        Some(id) => User::Id { id },
        None => User::Raw {
            raw: UserString {
                user_string: spec.to_string(),
            },
        },
    }
}

/// Parse `uid` or `uid:gid`, returning None for anything non-numeric.
fn parse_numeric_user(spec: &str) -> Option<UserId> {
    match spec.split_once(':') {
        Some((uid, gid)) => Some(UserId {
            uid: uid.parse().ok()?,
            gid: gid.parse().ok()?,
        }),
        None => {
            let uid = spec.parse().ok()?;
            Some(UserId { uid, gid: uid })
        }
    }
}

/// Build the process configuration for an exec'd command.
///
/// The container's own environment and working directory are applied here
/// because Apple's daemon gives an exec neither: see [`ProcessDefaults`].
fn exec_process_config(
    cmd: &[String],
    user: Option<&str>,
    terminal: bool,
    defaults: &ProcessDefaults,
    workdir: Option<&str>,
    env: &[String],
) -> ProcessConfiguration {
    ProcessConfiguration {
        executable: cmd.first().cloned().unwrap_or_default(),
        arguments: cmd.get(1..).map(<[String]>::to_vec).unwrap_or_default(),
        environment: merged_environment(&defaults.environment, env),
        working_directory: absolute_or_root([workdir, Some(defaults.working_directory.as_str())]),
        terminal,
        user: to_apple_user(user),
        supplemental_groups: vec![],
        rlimits: vec![],
    }
}

/// The container's own environment with per-exec entries layered on top.
///
/// Apple's daemon takes the whole environment array and does no merging of its
/// own, so a name given here has to be the only entry under that name.
fn merged_environment(defaults: &[String], extra: &[String]) -> Vec<String> {
    let key_of = |entry: &str| {
        entry
            .split_once('=')
            .map_or(entry, |(key, _)| key)
            .to_string()
    };
    let injected: Vec<String> = extra.iter().map(|entry| key_of(entry)).collect();
    let mut merged: Vec<String> = defaults
        .iter()
        .filter(|entry| !injected.contains(&key_of(entry)))
        .cloned()
        .collect();
    merged.extend(extra.iter().cloned());
    merged
}

/// First absolute candidate, or `/` when none is usable.
///
/// The daemon has no "unset" working directory: it chdirs into whatever string
/// it is given, so a relative or empty value would fail the process outright.
fn absolute_or_root<'a>(candidates: impl IntoIterator<Item = Option<&'a str>>) -> String {
    candidates
        .into_iter()
        .flatten()
        .find(|dir| dir.starts_with('/'))
        .unwrap_or("/")
        .to_string()
}

/// The directory a container's processes run in.
///
/// Docker and Podman leave the exec working directory unset so it inherits the
/// container's, which comes from the image's `WorkingDir`. Apple's daemon has
/// no such inheritance, so the directory is resolved once here and applied to
/// both the init process and every exec.
///
/// The resolved `workspaceFolder` comes first: that is where the devcontainer
/// spec runs lifecycle commands, and it may be a subdirectory of the workspace
/// mount (one project of a monorepo). The mount destination is the fallback for
/// a container without a resolved folder, and the image's `WorkingDir` for one
/// without a workspace at all.
fn container_working_directory(
    workspace_folder: Option<&str>,
    workspace_mount: Option<&WorkspaceMount>,
    image_working_dir: Option<&str>,
) -> String {
    absolute_or_root([
        workspace_folder,
        workspace_mount.map(|ws| ws.target.as_str()),
        image_working_dir,
    ])
}

/// A boxed daemon future.
type DaemonFut<'a, T> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<T, AppleContainerError>> + Send + 'a>,
>;

/// The daemon calls a captured exec drives, behind a seam.
///
/// `create_process` only registers a process; only `start_process` runs it, and
/// only `wait_process` reports its real status. Issue #4 was that sequence
/// collapsing to a bare create with a hardcoded exit code, which no test can
/// observe through a concrete XPC client — so the sequence is expressed against
/// this trait and a stand-in stands in for the daemon in tests.
trait ExecDaemon: Send + Sync {
    fn create_process<'a>(
        &'a self,
        container_id: &'a str,
        process_id: &'a str,
        config: &'a ProcessConfiguration,
        stdin: std::os::fd::RawFd,
        stdout: std::os::fd::RawFd,
        stderr: Option<std::os::fd::RawFd>,
    ) -> DaemonFut<'a, ()>;

    fn start_process<'a>(&'a self, container_id: &'a str, process_id: &'a str)
    -> DaemonFut<'a, ()>;

    /// Wait for a process's exit, signalling `issued` as the request goes out.
    ///
    /// The signal is what orders the wait ahead of the start; see
    /// [`start_with_registered_exit_wait`].
    fn wait_process<'a>(
        &'a self,
        container_id: &'a str,
        process_id: &'a str,
        issued: tokio::sync::oneshot::Sender<()>,
    ) -> DaemonFut<'a, i32>;

    fn kill_process<'a>(
        &'a self,
        container_id: &'a str,
        process_id: &'a str,
        signal: i32,
    ) -> DaemonFut<'a, ()>;
}

impl ExecDaemon for AppleContainerClient {
    fn create_process<'a>(
        &'a self,
        container_id: &'a str,
        process_id: &'a str,
        config: &'a ProcessConfiguration,
        stdin: std::os::fd::RawFd,
        stdout: std::os::fd::RawFd,
        stderr: Option<std::os::fd::RawFd>,
    ) -> DaemonFut<'a, ()> {
        Box::pin(AppleContainerClient::create_process(
            self,
            container_id,
            process_id,
            config,
            stdin,
            stdout,
            stderr,
        ))
    }

    fn start_process<'a>(
        &'a self,
        container_id: &'a str,
        process_id: &'a str,
    ) -> DaemonFut<'a, ()> {
        Box::pin(AppleContainerClient::start_process(
            self,
            container_id,
            process_id,
        ))
    }

    fn wait_process<'a>(
        &'a self,
        container_id: &'a str,
        process_id: &'a str,
        issued: tokio::sync::oneshot::Sender<()>,
    ) -> DaemonFut<'a, i32> {
        Box::pin(AppleContainerClient::wait_process_issuing(
            self,
            container_id,
            process_id,
            issued,
        ))
    }

    fn kill_process<'a>(
        &'a self,
        container_id: &'a str,
        process_id: &'a str,
        signal: i32,
    ) -> DaemonFut<'a, ()> {
        Box::pin(AppleContainerClient::kill_process(
            self,
            container_id,
            process_id,
            signal,
        ))
    }
}

/// The daemon call a container stop drives, behind a seam.
///
/// Separate from [`ExecDaemon`] because it is a container-level call, and
/// behind a trait for the same reason that one is: the retry in
/// [`stop_past_stale_process_records`] is only observable if a test can make
/// the first attempt fail and the next one succeed.
trait StopDaemon: Send + Sync {
    fn stop<'a>(&'a self, container_id: &'a str) -> DaemonFut<'a, ()>;
}

impl StopDaemon for AppleContainerClient {
    fn stop<'a>(&'a self, container_id: &'a str) -> DaemonFut<'a, ()> {
        Box::pin(AppleContainerClient::stop(self, container_id))
    }
}

/// Stop a container, retrying once past the daemon's stale process records.
///
/// `containerCreateProcess` registers a process with the daemon before the
/// guest has accepted it, and that record survives a guest-side refusal — an
/// image with no passwd entry for the requested user, say. The daemon's stop
/// handler then tries to delete a process the guest has never heard of, fails
/// with `invalidState`, and fails the whole stop with it, so one refused
/// `dev exec` — or one refused readiness probe — leaves a container that can
/// be neither stopped nor removed.
///
/// Nothing here can release such a record directly. `containerCreateProcess`,
/// `containerStartProcess`, `containerWait`, `containerResize` and
/// `containerKill` are the whole of the daemon's process surface (its
/// `DeleteProcess` is an internal guest RPC, not an XPC route), and a kill
/// deletes nothing for a process that never ran. The failed stop is what
/// discards the records, though, so the attempt behind it is the one that gets
/// through. Retrying is safe for every other failure too: a stop is
/// idempotent, and a container that stopped on the first attempt loses only
/// the second call.
async fn stop_past_stale_process_records(
    daemon: &dyn StopDaemon,
    id: &str,
) -> Result<(), DevError> {
    let refused = match daemon.stop(id).await {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    daemon.stop(id).await.map_err(|again| {
        DevError::Runtime(format!(
            "Failed to stop container: {again} (an earlier attempt failed with: {refused})"
        ))
    })
}

/// Put a process's exit wait on the wire before its start request.
///
/// `create_process` only registers a process; only `start_process` runs it.
/// The daemon, though, never answers a `containerWait` that reaches it while
/// it is recording that process's exit, so a wait sent after the start is lost
/// whenever the command finishes first — a short command like `echo` usually
/// does, which is the `dev exec` and lifecycle-hook hang in issue #4.
///
/// Polling the wait once is not enough to order the two. Every request is a
/// synchronous XPC send queued onto the blocking pool, so polling only queues
/// it: which thread runs first, and therefore which request the daemon sees
/// first, is the pool's business. `on_the_wire` is signalled from inside that
/// blocking closure immediately before the send, so the start goes out only
/// once the wait genuinely has. A wait registered while the process still
/// cannot exit is always answered.
async fn start_with_registered_exit_wait<W>(
    what: &str,
    executable: &str,
    exit_wait: &mut std::pin::Pin<&mut W>,
    on_the_wire: tokio::sync::oneshot::Receiver<()>,
    start: impl std::future::Future<Output = Result<(), AppleContainerError>>,
) -> Result<(), DevError>
where
    W: std::future::Future<Output = Result<i32, AppleContainerError>>,
{
    tokio::select! {
        biased;
        // Only a daemon-side failure can answer this early: a process that has
        // not been started has no exit to report. Taking the answer here also
        // keeps the caller from polling a future that has already completed.
        answered = exit_wait.as_mut() => Err(match answered {
            Err(e) => DevError::Runtime(format!("{what} wait failed: {e}")),
            Ok(code) => DevError::Runtime(format!(
                "{what} wait reported exit {code} for a process that was never started"
            )),
        }),
        // The wait's request has reached the daemon; start the process behind
        // it. A dropped signal means the wait will never report anything, and
        // starting anyway is what surfaces that as a failure rather than as a
        // process nothing is watching.
        _ = on_the_wire => start
            .await
            .map_err(|e| DevError::Runtime(start_failure(what, executable, &e.to_string()))),
    }
}

/// How a failure of the start step is worded, so the wording and the code that
/// reads it back cannot drift apart.
const START_FAILED: &str = "start failed";

/// How a start failure the daemon blamed on the executable itself is worded,
/// for the same reason.
const NO_SUCH_EXECUTABLE: &str = "the image has no such executable";

/// Word a failed start, saying whether it was the executable's fault.
///
/// The attribution is made here because this is the only place that has both
/// halves of it: what the daemon said, and which executable this exec asked
/// it to run. [`is_missing_command_failure`] then reads the verdict back
/// rather than re-deriving it from prose that no longer names the command.
fn start_failure(what: &str, executable: &str, reported: &str) -> String {
    match blames_the_executable(executable, reported) {
        true => format!("{what} {START_FAILED}: {NO_SUCH_EXECUTABLE} ({reported})"),
        false => format!("{what} {START_FAILED}: {reported}"),
    }
}

/// Whether a start failure is about the executable this exec named, rather
/// than about something else the start step touches.
///
/// The start step does more than `execve`: it chdirs into the working
/// directory, and the guest has a rootfs and mounts under it. Each of those
/// fails with the same `ENOENT` and the same `strerror` text ("No such file or
/// directory"), so the phrase alone attributes nothing — which is what the
/// trait contract forbids. What does attribute it is the path the daemon
/// named: a failure to run `/bin/sh` names `/bin/sh`, while a workspace folder
/// that is not there names the folder.
///
/// Matched per path segment rather than as a substring, so an executable named
/// `sh` is not read out of an unrelated `/usr/share/...` in the message. When
/// nothing matches, this is the runtime's problem and not the image's, which
/// is the safe way for it to be wrong: readiness fails loudly instead of being
/// announced for a container no command can run in.
fn blames_the_executable(executable: &str, reported: &str) -> bool {
    if executable.is_empty() {
        return false;
    }
    let reported = reported.to_ascii_lowercase();
    if reported.contains("executable file not found") {
        return true;
    }
    if !reported.contains("no such file or directory") {
        return false;
    }
    let executable = executable.to_ascii_lowercase();
    reported
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';' | ':'))
        .any(|token| {
            token == executable
                || token
                    .rsplit_once('/')
                    .is_some_and(|(_, base)| base == executable)
        })
}

/// Whether an exec failure is the daemon refusing to run a command the image
/// does not have.
///
/// Deliberately narrow, on two axes. Only the *start* step can carry that
/// meaning: the daemon has accepted the process configuration by then and is
/// trying to execute it. A create failure, a wait failure and every XPC
/// transport error are the runtime failing to run anything at all and must
/// stay fatal to readiness, so the step is checked first.
///
/// The second axis is attribution: a start failure only counts when
/// [`blames_the_executable`] found the daemon naming the very command this
/// exec asked for. That verdict is recorded in the message as
/// [`NO_SUCH_EXECUTABLE`] when it is made, so nothing here has to guess at
/// wording the daemon has not been observed to use.
fn is_missing_command_failure(message: &str) -> bool {
    message
        .split_once(START_FAILED)
        .is_some_and(|(_, detail)| detail.contains(NO_SUCH_EXECUTABLE))
}

/// Create, start, and wait for one process, capturing its output. Stdin is
/// closed immediately, giving the process EOF on it right away; see
/// [`run_captured_process_with_input`] for the copy-in path that feeds it
/// a payload instead.
async fn run_captured_process(
    daemon: &dyn ExecDaemon,
    id: &str,
    proc_config: &ProcessConfiguration,
) -> Result<ExecResult, DevError> {
    run_captured_process_with_input(daemon, id, proc_config, Vec::new()).await
}

/// Create, start, and wait for one process, capturing its output and feeding
/// `stdin_payload` to it. An empty payload behaves byte-for-byte like the
/// unfed path: both stdin ends drop right after `create_process`, before the
/// readers start and before the wait is registered.
async fn run_captured_process_with_input(
    daemon: &dyn ExecDaemon,
    id: &str,
    proc_config: &ProcessConfiguration,
    stdin_payload: Vec<u8>,
) -> Result<ExecResult, DevError> {
    let exec = ExecLabels {
        what: "exec",
        id_prefix: "exec",
    };
    let (exit_code, output) = run_process(daemon, id, proc_config, exec, None, |ends| {
        ready_output_readers(ends, stdin_payload)
    })
    .await?;
    let (stdout, stderr) = output.collected().await?;
    Ok(ExecResult {
        exit_code,
        stdout,
        stderr,
    })
}

/// Create, start, and wait for one process whose stdio is the caller's own.
///
/// Follows [`run_captured_process_with_input`], except stderr stays on its own
/// descriptor all the way to `stdio.stderr`, and every pump is running before
/// the start so a daemon that reads stdin during the start cannot deadlock.
async fn run_piped_process(
    daemon: &dyn ExecDaemon,
    id: &str,
    proc_config: &ProcessConfiguration,
    mut stdio: PipedStdio,
) -> Result<i32, DevError> {
    let exec = ExecLabels {
        what: "piped exec",
        id_prefix: "exec-piped",
    };
    let mut unrecorded = stdio.unrecorded.take();
    let (exit_code, tasks) =
        run_process(daemon, id, proc_config, exec, unrecorded.as_mut(), |ends| {
            PipedTasks::spawn(stdio, ends)
        })
        .await?;
    // Held, confirmed, through the drain, so a signal after the exit waits
    // STOP_GRACE for the trailing output before the relays are let go.
    tasks.drained(unrecorded.as_mut()).await?;
    Ok(exit_code)
}

#[allow(clippy::too_many_arguments)]
async fn run_piped_exec(
    daemon: &dyn ExecDaemon,
    id: &str,
    defaults: &ProcessDefaults,
    cmd: &[String],
    user: Option<&str>,
    workdir: Option<&str>,
    env: &[String],
    stdio: PipedStdio,
) -> Result<i32, DevError> {
    let config = exec_process_config(cmd, user, false, defaults, workdir, env);
    run_piped_process(daemon, id, &config, stdio).await
}

/// How one kind of exec names itself in its errors and its process ids.
struct ExecLabels {
    what: &'static str,
    id_prefix: &'static str,
}

/// The host's ends of one exec's stdio pipes, once the daemon holds its own.
struct HostPipeEnds {
    stdin_write: os_pipe::PipeWriter,
    stdout_read: os_pipe::PipeReader,
    stderr_read: os_pipe::PipeReader,
}

/// The tasks moving one exec's stdio, which a failed exec has to cancel.
trait ExecPumps {
    /// Cancel every task and wait for them to let go of the pipes.
    fn released(self) -> impl std::future::Future<Output = ()> + Send;

    /// Resolves once relaying the process's output to the caller has failed,
    /// a reader that went away included, which ends the wait for the process
    /// before it exits. Never resolves for pumps that only capture.
    fn output_failed(&mut self) -> impl std::future::Future<Output = DevError> + Send;
}

/// Create, start, and wait for one process, with `start_pumps` wiring its
/// stdio before the start. Returns the exit code and the pumps, which the
/// caller drains.
async fn run_process<P: ExecPumps>(
    daemon: &dyn ExecDaemon,
    id: &str,
    proc_config: &ProcessConfiguration,
    exec: ExecLabels,
    unrecorded: Option<&mut UnrecordedRun>,
    start_pumps: impl FnOnce(HostPipeEnds) -> Result<P, DevError>,
) -> Result<(i32, P), DevError> {
    let (process_id, ends) = create_process_with_pipes(daemon, id, proc_config, &exec)
        .await
        .map_err(DevError::not_started)?;
    let pumps = start_pumps(ends).map_err(DevError::not_started)?;

    let (issued, on_the_wire) = tokio::sync::oneshot::channel();
    let exit_wait = daemon.wait_process(id, &process_id, issued);
    tokio::pin!(exit_wait);
    let start = daemon.start_process(id, &process_id);
    let stop = ProcessStop {
        daemon,
        id,
        process_id: &process_id,
        warn: &warn_on_stderr,
    };
    if let Err(e) = start_with_registered_exit_wait(
        exec.what,
        &proc_config.executable,
        &mut exit_wait,
        on_the_wire,
        start,
    )
    .await
    {
        stop.or_abandon(unrecorded.as_deref(), Abandoned::NeverStarted, pumps)
            .await;
        return Err(DevError::not_started(e));
    }
    stop.wait_for_exit(exit_wait, pumps, unrecorded, exec.what)
        .await
}

/// One started process and the daemon that runs it, and the one policy for
/// stopping it before its exit, for the interactive and the piped paths.
struct ProcessStop<'a> {
    daemon: &'a dyn ExecDaemon,
    id: &'a str,
    process_id: &'a str,
    /// Where a stop's warnings are printed.
    warn: &'a (dyn Fn(Vec<String>) + Sync),
}

impl ProcessStop<'_> {
    /// Stop the process with `signal` if the run is unrecorded, and report it.
    /// Returns whether the exit was seen.
    ///
    /// A recorded run is never signalled here: the caller hangs up the session
    /// it recorded, which lets the session's own traps run. A kill would skip
    /// them.
    async fn stop<W>(
        &self,
        unrecorded: Option<&UnrecordedRun>,
        signal: i32,
        exit_wait: Option<std::pin::Pin<&mut W>>,
    ) -> bool
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        let Some(run) = unrecorded else { return false };
        let outcome = self.stop_process(signal, exit_wait).await;
        let exit_seen = outcome.exit_seen;
        report_stop(outcome, run, self.warn);
        exit_seen
    }

    /// The endings with no usable exit wait: an unrecorded run is stopped as
    /// `abandoned` calls for and never confirmed, anything else keeps the
    /// single unbounded SIGKILL. The exit wait is already registered with the
    /// daemon, so the kill is what has that wait answered rather than left
    /// outstanding. A refused kill of a process that never started is
    /// expected and not reported; every other failure is.
    async fn abandon(&self, unrecorded: Option<&UnrecordedRun>, abandoned: Abandoned) {
        let warnings = match (unrecorded, abandoned) {
            (Some(_), Abandoned::NeverStarted) => self.kill_bounded().await.warnings,
            (Some(_), Abandoned::WaitFailed) => {
                let stopped = self.stop_process(libc::SIGTERM, no_exit_wait());
                stopped.await.warnings
            }
            (None, _) => {
                let refused = self.kill_unbounded().await;
                let reported = refused.filter(|_| abandoned == Abandoned::WaitFailed);
                reported.into_iter().collect()
            }
        };
        (self.warn)(warnings);
    }

    /// One bounded SIGKILL, a refusal of it kept apart in `refused_sends`.
    async fn kill_bounded(&self) -> StopOutcome {
        let mut outcome = StopOutcome::default();
        let (daemon, id, process_id) = (self.daemon, self.id, self.process_id);
        send_signal_bounded(daemon, id, process_id, libc::SIGKILL, &mut outcome).await;
        outcome
    }

    /// [`stop_unrecorded_process`] on this process. Never prints.
    async fn stop_process<W>(
        &self,
        signal: i32,
        exit_wait: Option<std::pin::Pin<&mut W>>,
    ) -> StopOutcome
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        let (daemon, id, process_id) = (self.daemon, self.id, self.process_id);
        stop_unrecorded_process(daemon, id, process_id, signal, exit_wait).await
    }

    /// SIGKILL, unbounded, returning the warning for a refused send.
    async fn kill_unbounded(&self) -> Option<String> {
        let killed = self
            .daemon
            .kill_process(self.id, self.process_id, libc::SIGKILL)
            .await;
        killed.err().map(|e| refused_send(libc::SIGKILL, &e))
    }

    /// The interactive process's status. A seen exit confirms an unrecorded
    /// run. A failed exit wait leaves nothing to wait on, so an unrecorded run
    /// is abandoned as the piped path abandons one. A recorded run is left to
    /// the session release.
    async fn interactive_exit(
        &self,
        unrecorded: Option<&UnrecordedRun>,
        exited: Result<i32, AppleContainerError>,
    ) -> Result<i32, DevError> {
        match (&exited, unrecorded) {
            (Ok(_), _) => confirm_exit(unrecorded),
            (Err(_), Some(_)) => self.abandon(unrecorded, Abandoned::WaitFailed).await,
            (Err(_), None) => {}
        }
        interactive_exit(exited)
    }

    /// [`TERMINATION_GRACE`] for an unrecorded `-it` run whose relay ended:
    /// the run is still held, so a stop exec asks for meanwhile is carried
    /// out, and the kill when the grace runs out is bounded and watches for
    /// the exit. A kill whose exit is not seen leaves the process possibly
    /// running, which is `dev` failing, not the command's status.
    async fn unrecorded_grace<W>(
        &self,
        run: &mut UnrecordedRun,
        mut wait: std::pin::Pin<&mut W>,
    ) -> Result<i32, DevError>
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        let ended = tokio::select! {
            ended = tokio::time::timeout(TERMINATION_GRACE, wait.as_mut()) => ended,
            signal = run.stop_requested() => {
                self.stop(Some(run), signal, Some(wait)).await;
                return Err(stopped_by_signal("exec_interactive", signal));
            }
        };
        if let Ok(exited) = ended {
            return self.interactive_exit(Some(run), exited).await;
        }
        if self.stop(Some(run), libc::SIGKILL, Some(wait)).await {
            return Ok(KILLED_AFTER_THE_GRACE);
        }
        Err(DevError::Runtime(
            "exec_interactive: no exit seen after the kill at the end of the grace".into(),
        ))
    }

    /// Pass `setup` through, stopping an unrecorded run first if it failed, so
    /// an error here does not leave the started process running.
    async fn on_failed_setup<T, W>(
        &self,
        unrecorded: Option<&UnrecordedRun>,
        exit_wait: std::pin::Pin<&mut W>,
        setup: Result<T, DevError>,
    ) -> Result<T, DevError>
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        if setup.is_err() {
            self.stop(unrecorded, libc::SIGTERM, Some(exit_wait)).await;
        }
        setup
    }

    /// Wait for the started process to exit, stopping it instead when its
    /// output fails or exec asks for a stop.
    async fn wait_for_exit<P: ExecPumps, W>(
        &self,
        mut exit_wait: std::pin::Pin<&mut W>,
        mut pumps: P,
        mut unrecorded: Option<&mut UnrecordedRun>,
        what: &str,
    ) -> Result<(i32, P), DevError>
    where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        // Biased so a process that has exited is finished the usual way, which
        // still reports a reader that went away while it was drained.
        let exited = tokio::select! {
            biased;
            exited = &mut exit_wait => exited,
            failed = pumps.output_failed() => {
                let signal = stop_signal_for(&failed);
                let wait = Some(exit_wait.as_mut());
                self.and_release(unrecorded.as_deref(), signal, wait, pumps).await;
                return Err(failed);
            }
            signal = requested_stop(unrecorded.as_deref_mut()) => {
                let wait = Some(exit_wait.as_mut());
                self.and_release(unrecorded.as_deref(), signal, wait, pumps).await;
                return Err(stopped_by_signal(what, signal));
            }
        };
        match exited {
            Ok(code) => {
                confirm_exit(unrecorded.as_deref());
                Ok((code, pumps))
            }
            Err(e) => {
                self.or_abandon(unrecorded.as_deref(), Abandoned::WaitFailed, pumps)
                    .await;
                Err(DevError::Runtime(format!("{what} wait failed: {e}")))
            }
        }
    }

    /// [`Self::stop`], then release the pumps of a run that ended before its
    /// exit. Always releases explicitly: dropping `PipedTasks` would detach
    /// the relays and leave the stdin pump reading the caller's stdin.
    async fn and_release<P: ExecPumps, W>(
        &self,
        unrecorded: Option<&UnrecordedRun>,
        signal: i32,
        exit_wait: Option<std::pin::Pin<&mut W>>,
        pumps: P,
    ) where
        W: std::future::Future<Output = Result<i32, AppleContainerError>>,
    {
        self.stop(unrecorded, signal, exit_wait).await;
        pumps.released().await;
    }

    /// [`Self::abandon`], then release the pumps. They are cancelled rather
    /// than waited out: a process the daemon refused to start has no exit to
    /// close the write ends it dup'd in `create_process`, and a kill closes
    /// nothing for a process that never ran, so its readers would never reach
    /// EOF.
    async fn or_abandon<P: ExecPumps>(
        &self,
        unrecorded: Option<&UnrecordedRun>,
        abandoned: Abandoned,
        pumps: P,
    ) {
        self.abandon(unrecorded, abandoned).await;
        pumps.released().await;
    }
}

/// Register one process with the daemon on three fresh pipes, returning its
/// id and the ends the host keeps.
async fn create_process_with_pipes(
    daemon: &dyn ExecDaemon,
    id: &str,
    proc_config: &ProcessConfiguration,
    exec: &ExecLabels,
) -> Result<(String, HostPipeEnds), DevError> {
    let (stdin_read, stdin_write) = exec_pipe()?;
    let (stdout_read, stdout_write) = exec_pipe()?;
    let (stderr_read, stderr_write) = exec_pipe()?;

    let process_id = next_process_id(exec.id_prefix);

    daemon
        .create_process(
            id,
            &process_id,
            proc_config,
            stdin_read.as_raw_fd(),
            stdout_write.as_raw_fd(),
            Some(stderr_write.as_raw_fd()),
        )
        .await
        .map_err(|e| DevError::Runtime(format!("{} failed: {e}", exec.what)))?;

    // The daemon holds its own copies of all three descriptors now. Closing
    // ours lets the readers see EOF once the process exits.
    drop(stdin_read);
    drop(stdout_write);
    drop(stderr_write);
    let ends = HostPipeEnds {
        stdin_write,
        stdout_read,
        stderr_read,
    };
    Ok((process_id, ends))
}

/// The pumps of one piped exec: the caller's stdin into the process, if it
/// has one, and the process's stdout and stderr out to the caller.
struct PipedTasks {
    stdin: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    stdout: tokio::task::JoinHandle<()>,
    stderr: tokio::task::JoinHandle<Result<(), DevError>>,
    /// What the stdout relay failed with, if it failed.
    stdout_failed: tokio::sync::oneshot::Receiver<DevError>,
}

impl PipedTasks {
    fn spawn(stdio: PipedStdio, ends: HostPipeEnds) -> Result<Self, DevError> {
        let PipedStdio {
            stdin,
            stdout,
            stderr,
            ..
        } = stdio;
        let stdin = match stdin {
            Some(stdin) => Some(tokio::spawn(forward_stdin(
                stdin,
                watch_write(ends.stdin_write)?,
            ))),
            // Closed before the start, so the process reads EOF at once.
            None => {
                drop(ends.stdin_write);
                None
            }
        };
        let stdout_read = watch_read(ends.stdout_read, "stdout")?;
        let stderr_read = watch_read(ends.stderr_read, "stderr")?;
        let (failed, stdout_failed) = tokio::sync::oneshot::channel();
        Ok(Self {
            stdin,
            stdout: tokio::spawn(relay_stdout(stdout_read, stdout, failed)),
            stderr: tokio::spawn(relay_output(stderr_read, stderr, HostStream::Stderr)),
            stdout_failed,
        })
    }

    fn abort_stdin(&self) {
        if let Some(stdin) = &self.stdin {
            stdin.abort();
        }
    }

    /// Both relays, once each has reached EOF. The stdin pump is aborted, not
    /// awaited: the caller's stdin may never end.
    async fn finished(mut self) -> Result<(), DevError> {
        self.abort_stdin();
        let (stdout, stderr) = tokio::join!(self.stdout, self.stderr);
        if let Ok(failed) = self.stdout_failed.try_recv() {
            return Err(failed);
        }
        finish_relay(stdout, "stdout")?;
        finish_relay(stderr, "stderr")?
    }

    /// [`Self::finished`] for a process whose exit was seen. Its unrecorded
    /// run has nothing left to signal, so a stop exec asks for gives the drain
    /// [`STOP_GRACE`] more and then lets it go: a grandchild holding the output
    /// must not stall exec for the whole release budget.
    async fn drained(self, unrecorded: Option<&mut UnrecordedRun>) -> Result<(), DevError> {
        let Some(run) = unrecorded else {
            return self.finished().await;
        };
        let relays = [self.stdout.abort_handle(), self.stderr.abort_handle()];
        let finished = self.finished();
        tokio::pin!(finished);
        tokio::select! {
            drained = &mut finished => return drained,
            _ = run.stop_requested() => {}
        }
        let drained = tokio::time::timeout(STOP_GRACE, finished).await;
        drained.unwrap_or_else(|_| {
            relays.iter().for_each(tokio::task::AbortHandle::abort);
            Ok(())
        })
    }
}

fn finish_relay<T>(joined: Result<T, tokio::task::JoinError>, stream: &str) -> Result<T, DevError> {
    joined.map_err(|e| DevError::Runtime(format!("{stream} relay join: {e}")))
}

impl ExecPumps for PipedTasks {
    async fn released(self) {
        self.abort_stdin();
        self.stdout.abort();
        self.stderr.abort();
        let stdin = async {
            if let Some(stdin) = self.stdin {
                let _ = stdin.await;
            }
        };
        let _ = tokio::join!(stdin, self.stdout, self.stderr);
    }

    async fn output_failed(&mut self) -> DevError {
        match (&mut self.stdout_failed).await {
            Ok(failed) => failed,
            // The relay reached EOF, leaving the exit to end the wait.
            Err(_) => std::future::pending().await,
        }
    }
}

/// Which of the caller's streams a relay writes to.
#[derive(Clone, Copy)]
enum HostStream {
    Stdout,
    Stderr,
}

impl HostStream {
    fn name(self) -> &'static str {
        match self {
            HostStream::Stdout => "stdout",
            HostStream::Stderr => "stderr",
        }
    }
}

/// Relay the process's stdout, handing any failure to `failed` rather than
/// returning it, so the wait for the process can end on it.
async fn relay_stdout<R, W>(reader: R, writer: W, failed: tokio::sync::oneshot::Sender<DevError>)
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    if let Err(e) = relay_output(reader, writer, HostStream::Stdout).await {
        // Unsent only when nobody is waiting on the process any more.
        let _ = failed.send(e);
    }
}

/// Copy `reader` into `writer` until EOF, flushing after every chunk.
///
/// The flush is the point: ssh is interactive, and a buffered writer would
/// hold the handshake back until its buffer filled. A failed stderr write is
/// ignored, as Docker's demux does, so a closed host stderr cannot end the
/// session; the pipe is still drained, so the process never blocks on it.
async fn relay_output<R, W>(
    mut reader: R,
    mut writer: W,
    stream: HostStream,
) -> Result<(), DevError>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut chunk = [0u8; 8192];
    loop {
        let read = reader
            .read(&mut chunk)
            .await
            .map_err(|e| DevError::Runtime(format!("relay {}: {e}", stream.name())))?;
        if read == 0 {
            return Ok(());
        }
        let bytes = &chunk[..read];
        match stream {
            HostStream::Stdout => {
                write_host_stdout(&mut writer, bytes)
                    .await
                    .map_err(|e| match e {
                        DevError::Io(e) => DevError::Runtime(format!("relay stdout: {e}")),
                        closed => closed,
                    })?
            }
            HostStream::Stderr => {
                let _ = writer.write_all(bytes).await;
                let _ = writer.flush().await;
            }
        }
    }
}

/// Decide what happens to the stdin pipe and start draining the output pipes.
///
/// Drained from here on either way, so a process that fills a pipe buffer can
/// still reach its exit. An empty payload gives the process EOF on stdin
/// right away — nothing writes to it, so a command that reads stdin would
/// otherwise block forever. A non-empty payload keeps the write end alive in
/// a task the caller can abort, so the start never races a truncated write.
fn ready_output_readers(
    ends: HostPipeEnds,
    stdin_payload: Vec<u8>,
) -> Result<OutputReaders, DevError> {
    if stdin_payload.is_empty() {
        drop(ends.stdin_write);
        OutputReaders::draining(ends.stdout_read, ends.stderr_read)
    } else {
        OutputReaders::feeding(
            ends.stdout_read,
            ends.stderr_read,
            ends.stdin_write,
            stdin_payload,
        )
    }
}

/// How long an exit is awaited after a signal.
const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

/// The bound on each `kill_process` call. Every XPC call is a blocking send, so
/// a timeout abandons only the future; that is tolerated because the process
/// exits through `process::exit`.
const STOP_CALL_BUDGET: std::time::Duration = std::time::Duration::from_secs(1);

// A stop is two calls and two waits. It has to finish inside exec's own bound,
// or exec drops the run mid-stop and loses the warnings and the confirmation.
const _: () = assert!(
    2 * (STOP_CALL_BUDGET.as_millis() + STOP_GRACE.as_millis())
        < crate::session::RELEASE_BUDGET.as_millis()
);

/// How long an interactive process has to exit, once its relay ended or it
/// was terminated, before it is killed and given up on.
const TERMINATION_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// The status reported for a process killed after [`TERMINATION_GRACE`], the
/// way a shell reports a signalled child.
const KILLED_AFTER_THE_GRACE: i32 = 128 + libc::SIGTERM;

/// The wait type for a stop that has no exit wait to give.
type NoExitWait = std::future::Pending<Result<i32, AppleContainerError>>;

fn no_exit_wait<'a>() -> Option<std::pin::Pin<&'a mut NoExitWait>> {
    None
}

/// Why a process is given up with no exit wait to watch it go.
#[derive(Clone, Copy, PartialEq)]
enum Abandoned {
    /// Its start failed. It never ran, so it gets SIGKILL at once, and a
    /// refused kill is expected: cleaning it up is not a stop of a command.
    NeverStarted,
    /// Its exit wait failed. It may be running, so it is terminated first and
    /// whatever goes wrong is reported.
    WaitFailed,
}

/// The exit was seen: whatever the run's future still has to do, the process
/// is gone.
fn confirm_exit(unrecorded: Option<&UnrecordedRun>) {
    if let Some(run) = unrecorded {
        run.confirm_stopped();
    }
}

/// What a stop saw. `exit_seen` is true only when the exit wait answered `Ok`;
/// an accepted SIGKILL alone does not count.
#[derive(Default)]
struct StopOutcome {
    exit_seen: bool,
    warnings: Vec<String>,
    /// Kept apart because a seen exit explains them: the process was gone.
    refused_sends: Vec<String>,
}

impl StopOutcome {
    fn settled(mut self) -> Self {
        if !self.exit_seen {
            self.warnings.append(&mut self.refused_sends);
        }
        self.refused_sends.clear();
        self
    }
}

/// Stop an unrecorded run's process: send `signal`, give it a grace to exit,
/// then SIGKILL and give it another. Never prints; see [`report_stop`].
async fn stop_unrecorded_process<W>(
    daemon: &dyn ExecDaemon,
    id: &str,
    process_id: &str,
    signal: i32,
    mut exit_wait: Option<std::pin::Pin<&mut W>>,
) -> StopOutcome
where
    W: std::future::Future<Output = Result<i32, AppleContainerError>>,
{
    let mut outcome = StopOutcome::default();
    send_signal_bounded(daemon, id, process_id, signal, &mut outcome).await;
    if signal != libc::SIGKILL {
        if exit_wait.is_none() {
            tokio::time::sleep(STOP_GRACE).await;
        } else if await_exit(&mut exit_wait, &mut outcome).await {
            return outcome.settled();
        }
        send_signal_bounded(daemon, id, process_id, libc::SIGKILL, &mut outcome).await;
    }
    await_exit(&mut exit_wait, &mut outcome).await;
    outcome.settled()
}

async fn send_signal_bounded(
    daemon: &dyn ExecDaemon,
    id: &str,
    process_id: &str,
    signal: i32,
    outcome: &mut StopOutcome,
) {
    let sent = tokio::time::timeout(
        STOP_CALL_BUDGET,
        daemon.kill_process(id, process_id, signal),
    )
    .await;
    match sent {
        Ok(Ok(())) => {}
        Ok(Err(e)) => outcome.refused_sends.push(refused_send(signal, &e)),
        Err(_) => outcome.warnings.push(format!(
            "Warning: gave up after {}s sending signal {signal}",
            STOP_CALL_BUDGET.as_secs()
        )),
    }
}

fn refused_send(signal: i32, error: &AppleContainerError) -> String {
    format!("Warning: could not send signal {signal}: {error}")
}

/// Wait up to [`STOP_GRACE`] for the exit. An answered wait is spent, so it is
/// taken out of `exit_wait` and never polled again.
async fn await_exit<W>(
    exit_wait: &mut Option<std::pin::Pin<&mut W>>,
    outcome: &mut StopOutcome,
) -> bool
where
    W: std::future::Future<Output = Result<i32, AppleContainerError>>,
{
    let Some(wait) = exit_wait.as_mut() else {
        return false;
    };
    match tokio::time::timeout(STOP_GRACE, wait.as_mut()).await {
        Ok(Ok(_)) => {
            *exit_wait = None;
            outcome.exit_seen = true;
        }
        Ok(Err(e)) => {
            *exit_wait = None;
            outcome
                .warnings
                .push(format!("Warning: could not wait for the exit: {e}"));
        }
        Err(_) => {}
    }
    outcome.exit_seen
}

/// Print a stop's warnings and confirm it if the exit was seen, before the run
/// resolves.
fn report_stop(outcome: StopOutcome, run: &UnrecordedRun, warn: &dyn Fn(Vec<String>)) {
    warn(outcome.warnings);
    if outcome.exit_seen {
        run.confirm_stopped();
    }
}

/// A raw terminal needs CRLF to keep the lines from staircasing.
fn warn_on_raw_terminal(warnings: Vec<String>) {
    for warning in &warnings {
        eprint!("\r\n{warning}\r\n");
    }
}

fn warn_on_stderr(warnings: Vec<String>) {
    crate::commands::print_warnings(&mut std::io::stderr(), warnings);
}

/// Resolves with the signal exec asked for, and never for a run that is not
/// unrecorded. A helper rather than an inline `if`, because `select!` still
/// evaluates a disabled branch's expression.
async fn requested_stop(run: Option<&mut UnrecordedRun>) -> i32 {
    match run {
        Some(run) => run.stop_requested().await,
        None => std::future::pending().await,
    }
}

/// The readers (and, when a payload is being fed, the writer) of one captured
/// exec's stdio.
struct OutputReaders {
    stdout: tokio::task::JoinHandle<std::io::Result<String>>,
    stderr: tokio::task::JoinHandle<std::io::Result<String>>,
    stdin: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl OutputReaders {
    fn draining(
        stdout: os_pipe::PipeReader,
        stderr: os_pipe::PipeReader,
    ) -> Result<Self, DevError> {
        Ok(Self {
            stdout: read_pipe(stdout, "stdout")?,
            stderr: read_pipe(stderr, "stderr")?,
            stdin: None,
        })
    }

    /// Like `draining`, but also feeds `payload` into `stdin_write` on a
    /// task that can be aborted; see `write_pipe`.
    fn feeding(
        stdout: os_pipe::PipeReader,
        stderr: os_pipe::PipeReader,
        stdin_write: os_pipe::PipeWriter,
        payload: Vec<u8>,
    ) -> Result<Self, DevError> {
        Ok(Self {
            stdout: read_pipe(stdout, "stdout")?,
            stderr: read_pipe(stderr, "stderr")?,
            stdin: Some(write_pipe(stdin_write, payload)?),
        })
    }

    /// What both readers read, once each has reached EOF.
    ///
    /// The writer, if any, is aborted rather than awaited: once the exit
    /// wait has resolved, the process has either drained the payload to EOF
    /// (needed for it to exit 0) or failed before reading it all, and in the
    /// latter case the writer may be parked on a pipe the daemon still holds.
    async fn collected(self) -> Result<(String, String), DevError> {
        if let Some(stdin) = self.stdin {
            stdin.abort();
            let _ = stdin.await;
        }
        let (stdout, stderr) = tokio::join!(self.stdout, self.stderr);
        Ok((
            finish_task(stdout, "read", "stdout")?,
            finish_task(stderr, "read", "stderr")?,
        ))
    }
}

impl ExecPumps for OutputReaders {
    async fn output_failed(&mut self) -> DevError {
        std::future::pending().await
    }

    async fn released(self) {
        self.stdout.abort();
        self.stderr.abort();
        if let Some(stdin) = &self.stdin {
            stdin.abort();
        }
        let _ = tokio::join!(self.stdout, self.stderr);
        if let Some(stdin) = self.stdin {
            let _ = stdin.await;
        }
    }
}

/// Create a pipe, mapping the OS error into a runtime error.
fn exec_pipe() -> Result<(os_pipe::PipeReader, os_pipe::PipeWriter), DevError> {
    os_pipe::pipe().map_err(|e| DevError::Runtime(format!("pipe: {e}")))
}

/// Hand a pipe's read end to the reactor.
fn watch_read(
    reader: os_pipe::PipeReader,
    stream: &str,
) -> Result<tokio::net::unix::pipe::Receiver, DevError> {
    tokio::net::unix::pipe::Receiver::from_owned_fd(reader.into())
        .map_err(|e| DevError::Runtime(format!("watch {stream}: {e}")))
}

/// Hand a stdin pipe's write end to the reactor.
fn watch_write(writer: os_pipe::PipeWriter) -> Result<tokio::net::unix::pipe::Sender, DevError> {
    tokio::net::unix::pipe::Sender::from_owned_fd(writer.into())
        .map_err(|e| DevError::Runtime(format!("watch stdin: {e}")))
}

/// Drain a pipe to a string in a task that can be cancelled.
///
/// Read through the reactor rather than by parking a thread on the descriptor,
/// because only the former can be given up on. The daemon holds its own copy
/// of the write end for a process it never started, so such a read never sees
/// EOF; a blocking-pool thread stuck in it outlives the failed command, and
/// the tokio runtime waits for that pool as it shuts down, so `dev exec` and
/// `dev up` would exit only after printing nothing — the issue #4 hang, moved
/// onto the failure path.
fn read_pipe(
    reader: os_pipe::PipeReader,
    stream: &str,
) -> Result<tokio::task::JoinHandle<std::io::Result<String>>, DevError> {
    let mut reader = watch_read(reader, stream)?;
    Ok(tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = String::new();
        reader.read_to_string(&mut buf).await.map(|_| buf)
    }))
}

/// Feed `payload` into `writer` on a task that can be cancelled, dropping the
/// sender once every byte is written.
///
/// Dropping is what closes the pipe's last write end and gives the reading
/// process its EOF; a payload larger than the pipe buffer cannot be written
/// until the process reads, so this has to run on the reactor rather than
/// block a thread — the same argument `read_pipe` makes, in reverse: a
/// blocking writer parked on a pipe a refused-start process never reads would
/// outlive the command, and the tokio runtime waits for the blocking pool as
/// it shuts down.
fn write_pipe(
    writer: os_pipe::PipeWriter,
    payload: Vec<u8>,
) -> Result<tokio::task::JoinHandle<std::io::Result<()>>, DevError> {
    let mut writer = watch_write(writer)?;
    Ok(tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        writer.write_all(&payload).await
    }))
}

/// Unwrap the two error layers a pipe task can fail with; `verb` is what the
/// task does to `stream`.
fn finish_task<T>(
    joined: Result<std::io::Result<T>, tokio::task::JoinError>,
    verb: &str,
    stream: &str,
) -> Result<T, DevError> {
    joined
        .map_err(|e| DevError::Runtime(format!("{stream} {verb} join: {e}")))?
        .map_err(|e| DevError::Runtime(format!("{verb} {stream}: {e}")))
}

/// Convert our generic ContainerConfig to the Apple Containers configuration.
/// Merge environment variables from the OCI image config with the container
/// config env, matching Apple `container` CLI's `Parser.allEnv()` order:
/// image env → container config env → runtime env (later overrides earlier).
fn merge_env(image_env: &[String], container_env: &HashMap<String, String>) -> Vec<String> {
    let mut merged: HashMap<String, String> = HashMap::new();

    // 1. Image env as base.
    for entry in image_env {
        if let Some((k, v)) = entry.split_once('=') {
            merged.insert(k.to_string(), v.to_string());
        }
    }

    // 2. Container config env overrides image env.
    for (k, v) in container_env {
        merged.insert(k.clone(), v.clone());
    }

    merged
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect()
}

/// Apple's `vmexec` rejects container IDs longer than this (UUID length).
const MAX_CONTAINER_ID_LEN: usize = 36;

/// Shorten a container name to fit Apple's ID length limit.
///
/// Keeps the leading prefix for human readability and the trailing bytes for
/// uniqueness. `container_name()` emits `vsc-<dir>-<64-hex sha of abs path>`, so the
/// retained suffix is 18 hex chars of that hash — enough entropy that two workspaces
/// sharing a truncated prefix still get distinct IDs.
fn truncate_container_id(name: &str) -> String {
    if name.len() <= MAX_CONTAINER_ID_LEN {
        return name.to_string();
    }
    // 17 + '-' + 18 == MAX_CONTAINER_ID_LEN.
    format!("{}-{}", &name[..17], &name[name.len() - 18..])
}

/// Wrap a log file descriptor handed over by the daemon into an async reader.
///
/// The daemon may hand over a pipe or a plain log-file fd. Pipes go through the
/// reactor (a blocking-pool read on a pipe the daemon holds open can never be
/// given up on — the issue #4 hang); regular files read fine through the
/// blocking pool.
fn log_fd_reader(
    fd: std::os::fd::RawFd,
) -> Result<Box<dyn tokio::io::AsyncRead + Send + Unpin>, DevError> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let is_fifo =
        unsafe { libc::fstat(fd, &mut st) } == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFIFO;
    if is_fifo {
        let rx = tokio::net::unix::pipe::Receiver::from_owned_fd(owned)
            .map_err(|e| DevError::Runtime(format!("container logs pipe: {e}")))?;
        Ok(Box::new(rx))
    } else {
        Ok(Box::new(tokio::fs::File::from_std(std::fs::File::from(
            owned,
        ))))
    }
}

/// The init process argv: the entrypoint chain followed by the keep-alive
/// command — the same argv Docker builds from Entrypoint + Cmd, so `exec "$@"`
/// feature entrypoints chain into `sleep infinity` and the container stays up.
fn init_process_argv(entrypoint: Option<&[String]>) -> (String, Vec<String>) {
    let mut argv: Vec<String> = entrypoint.unwrap_or_default().to_vec();
    argv.push("sleep".to_string());
    argv.push("infinity".to_string());
    let executable = argv.remove(0);
    (executable, argv)
}

/// The TCP ports a container's configuration publishes on the host.
fn published_tcp_ports(published: &[PublishPort]) -> Vec<PortMapping> {
    published
        .iter()
        .filter(|p| p.protocol == "tcp")
        .map(|p| PortMapping {
            host: p.host_port,
            container: p.container_port,
        })
        .collect()
}

fn to_apple_config(
    config: &ContainerConfig,
    image: ImageDescription,
    image_config: &CachedImageConfig,
) -> ContainerConfiguration {
    for v in &config.volumes {
        eprintln!(
            "Warning: Apple Containers cannot mount named volume '{}'; skipping mount of '{}'",
            v.name, v.target
        );
    }
    for t in &config.tmpfs {
        eprintln!(
            "Warning: Apple Containers cannot mount a tmpfs; skipping mount of '{}'",
            t.target
        );
    }
    let mounts: Vec<Filesystem> = config
        .mounts
        .iter()
        .filter(|m| {
            // Virtiofs shares host paths; a bare named-volume source (as feature
            // mounts like docker-in-docker declare) has no host path to share.
            let is_host_path = m.source.is_absolute();
            if !is_host_path {
                eprintln!(
                    "Warning: Apple Containers cannot mount named volume '{}'; skipping mount of '{}'",
                    m.source.display(),
                    m.target
                );
            }
            is_host_path
        })
        .map(|m| Filesystem {
            fs_type: FSType::Virtiofs(Empty {}),
            source: m.source.display().to_string(),
            destination: m.target.clone(),
            options: if m.readonly {
                vec!["ro".to_string()]
            } else {
                vec![]
            },
        })
        .chain(config.workspace_mount.iter().map(|ws| Filesystem {
            fs_type: FSType::Virtiofs(Empty {}),
            source: ws.source.display().to_string(),
            destination: ws.target.clone(),
            options: vec![],
        }))
        .collect();

    let published_ports: Vec<PublishPort> = config
        .ports
        .iter()
        .map(|p| PublishPort {
            host_port: p.host,
            container_port: p.container,
            protocol: "tcp".to_string(),
        })
        .collect();

    let init_env = merge_env(&image_config.env, &config.env);

    let (executable, arguments) = init_process_argv(config.entrypoint.as_deref());
    let init_process = ProcessConfiguration {
        executable,
        arguments,
        environment: init_env,
        working_directory: container_working_directory(
            config.workspace_folder.as_deref(),
            config.workspace_mount.as_ref(),
            image_config.working_dir.as_deref(),
        ),
        terminal: false,
        user: User::Raw {
            raw: UserString {
                user_string: "root".to_string(),
            },
        },
        supplemental_groups: vec![],
        rlimits: vec![],
    };

    let id = truncate_container_id(&config.name);
    let hostname = id.clone();

    ContainerConfiguration {
        id,
        image,
        mounts,
        published_ports,
        labels: config.labels.clone(),
        init_process,
        resources: Resources {
            cpus: 4,
            memory_in_bytes: 1024 * 1024 * 1024, // 1 GiB
        },
        runtime_handler: "container-runtime-linux".to_string(),
        platform: apple_container::models::Platform {
            architecture: "arm64".to_string(),
            os: "linux".to_string(),
        },
        networks: vec![apple_container::models::NetworkInfo {
            network: "default".to_string(),
            options: apple_container::models::NetworkOptions {
                hostname: Some(hostname),
                mtu: Some(1280),
            },
        }],
        dns: Some(apple_container::models::DnsInfo {
            nameservers: vec![],
            search_domains: vec![],
            options: vec![],
        }),
    }
}

/// Whether a container's labels satisfy every `key=value` filter.
///
/// AND semantics, with an empty value meaning "any value for this key".
fn labels_match(labels: &HashMap<String, String>, filters: &[(&str, &str)]) -> bool {
    filters.iter().all(|(key, value)| {
        labels
            .get(*key)
            .is_some_and(|v| value.is_empty() || v == value)
    })
}

/// Fail a filtered query the daemon answered with an unreadable record for the
/// very container being asked about, and nothing else.
///
/// Skipping undecodable entries keeps unrelated containers discoverable, but
/// answering "nothing matched" for the caller's *own* container reads as "no
/// such container": `dev up` then creates a duplicate that the daemon rejects
/// with a confusing "already exists" instead of the decode failure that
/// explains it.
///
/// Two cases keep the tolerant behaviour. An unfiltered query asks about every
/// container rather than a specific one. And a query that *did* find a readable
/// container for these labels has what the caller came for — failing it would
/// cost `dev status`, `dev exec`, `dev shell` and `dev down` a container they
/// can reach, leaving the unreadable one impossible to clean up.
fn report_undecodable_match(
    undecodable: &[apple_container::models::UndecodableSnapshot],
    filters: &[(&str, &str)],
    readable_matches: usize,
) -> Result<(), DevError> {
    if filters.is_empty() || readable_matches > 0 {
        return Ok(());
    }
    match undecodable
        .iter()
        .find(|entry| labels_match(&entry.labels, filters))
    {
        Some(entry) => Err(DevError::Runtime(format!(
            "container '{}' belongs to this workspace but the daemon returned a record this \
             version cannot read ({}). Remove it with `container delete {}` and run `dev up` \
             again.",
            entry.id, entry.error, entry.id
        ))),
        None => Ok(()),
    }
}

impl ContainerRuntime for AppleRuntime {
    fn runtime_name(&self) -> &'static str {
        "apple"
    }

    fn pull_image(&self, _image: &str) -> BoxFut<'_, ()> {
        // Pulled inline in create_container so we can use the real descriptor.
        Box::pin(async { Ok(()) })
    }

    fn build_image(
        &self,
        dockerfile: &str,
        context: &Path,
        tag: &str,
        _build_args: &std::collections::HashMap<String, String>,
        no_cache: bool,
        verbose: bool,
    ) -> BoxFut<'_, ()> {
        let dockerfile = dockerfile.to_string();
        let context = context.to_path_buf();
        let tag = tag.to_string();
        Box::pin(async move {
            self.client
                .build(&dockerfile, &context, &tag, no_cache, verbose)
                .await
                .map_err(|e| DevError::BuildFailed(format!("{e}")))
        })
    }

    fn create_container(&self, config: &ContainerConfig) -> BoxFut<'_, String> {
        let config = config.clone();
        Box::pin(async move {
            let platform = serde_json::json!({
                "architecture": "arm64",
                "os": "linux"
            });
            let platform_json = serde_json::to_vec(&platform)
                .map_err(|e| DevError::Runtime(format!("serialize platform: {e}")))?;

            // Try to find the image in the local Apple Container store first.
            // Apple's image service treats all references as remote registry URLs,
            // so `localhost/foo:latest` gets parsed as hostname `localhost`.
            // Local images must be resolved from the image list before pulling.
            let image_desc_bytes = match self.find_local_image(&config.image).await {
                Some(desc) => desc,
                None => apple_container::build::pull_image(&config.image, &platform_json)
                    .await
                    .map_err(|e| DevError::Runtime(format!("pull image: {e}")))?,
            };

            apple_container::build::unpack_image(&image_desc_bytes, &platform_json)
                .await
                .map_err(|e| DevError::Runtime(format!("unpack image: {e}")))?;
            let image: ImageDescription = serde_json::from_slice(&image_desc_bytes)
                .map_err(|e| DevError::Runtime(format!("parse image descriptor: {e}")))?;

            // Fetch the OCI image config so the init process inherits the
            // image's expected environment and working directory.
            //
            // The blob the daemon just unpacked comes first: it is the exact
            // config this container will run with. The reference-keyed cache
            // carries no digest and never expires, so for a moving tag
            // (`node:22`) it can be months out of date — preferring it would
            // hand a freshly pulled image the previous one's PATH.
            let image_config = if let Some(c) = read_local_image_config(&image) {
                c
            } else if let Some(c) = read_cached_config(&config.image) {
                c
            } else if config.image.starts_with("localhost/") {
                // Local images have no registry to query; daemon handles env vars.
                CachedImageConfig::default()
            } else {
                match fetch_and_cache_oci_config(&config.image).await {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!(
                            "Warning: could not fetch image config for {}: {e}",
                            config.image
                        );
                        CachedImageConfig::default()
                    }
                }
            };

            let apple_config = to_apple_config(&config, image, &image_config);
            let id = apple_config.id.clone();

            // Report truncation here rather than in the caller: only this runtime
            // shortens IDs, and the Docker/Podman runtimes return a daemon-assigned
            // ID that never equals the requested name.
            if id != config.name {
                eprintln!(
                    "Container ID truncated to '{id}' to fit Apple's \
                     {MAX_CONTAINER_ID_LEN}-character limit."
                );
            }

            let kernel = self
                .client
                .get_default_kernel()
                .await
                .map_err(|e| DevError::Runtime(format!("Failed to get default kernel: {e}")))?;

            self.client
                .create(&apple_config, &kernel)
                .await
                .map_err(|e| DevError::Runtime(format!("Failed to create container: {e}")))?;

            self.remember_defaults(
                &id,
                ProcessDefaults {
                    working_directory: apple_config.init_process.working_directory.clone(),
                    environment: apple_config.init_process.environment.clone(),
                },
            );

            Ok(id)
        })
    }

    fn start_container(&self, id: &str) -> BoxFut<'_, ()> {
        let id = id.to_string();
        Box::pin(async move {
            let devnull = std::fs::File::open("/dev/null")
                .map_err(|e| DevError::Runtime(format!("Failed to open /dev/null: {e}")))?;
            let fd = devnull.as_raw_fd();
            self.client
                .bootstrap(&id, fd, fd, fd)
                .await
                .map_err(|e| DevError::Runtime(format!("Failed to bootstrap container: {e}")))?;

            self.client
                .start_process(&id, &id)
                .await
                .map_err(|e| DevError::Runtime(format!("Failed to start container: {e}")))?;

            Ok(())
        })
    }

    fn stop_container(&self, id: &str) -> BoxFut<'_, ()> {
        let id = id.to_string();
        Box::pin(async move { stop_past_stale_process_records(&self.client, &id).await })
    }

    fn remove_container(&self, id: &str) -> BoxFut<'_, ()> {
        let id = id.to_string();
        Box::pin(async move {
            self.client
                .delete(&id, true)
                .await
                .map_err(|e| DevError::Runtime(format!("Failed to remove container: {e}")))
        })
    }

    fn exec(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[(String, SecretValue)],
    ) -> BoxFut<'_, ExecResult> {
        let id = id.to_string();
        let cmd = cmd.to_vec();
        let user = user.map(|u| u.to_string());
        let workdir = workdir.map(|d| d.to_string());
        let env = env_assignments(env);
        Box::pin(async move {
            self.exec_impl(&id, &cmd, user.as_deref(), workdir.as_deref(), &env)
                .await
        })
    }

    fn exec_reports_missing_command(&self, error: &DevError) -> bool {
        is_missing_command_failure(&error.to_string())
    }

    fn exec_interactive(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[(String, SecretValue)],
    ) -> BoxFut<'_, i32> {
        let exec = InteractiveExec::new(user, workdir, env, KeyHandling::Rewrite, None);
        self.exec_interactive_with(id, cmd, exec)
    }

    fn exec_interactive_raw(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[(String, SecretValue)],
        unrecorded: Option<UnrecordedRun>,
    ) -> BoxFut<'_, i32> {
        let exec = InteractiveExec::new(user, workdir, env, KeyHandling::Raw, unrecorded);
        self.exec_interactive_with(id, cmd, exec)
    }

    fn inspect_container(&self, id: &str) -> BoxFut<'_, ContainerInfo> {
        let id = id.to_string();
        Box::pin(async move {
            let snapshot = self
                .client
                .get(&id)
                .await
                .map_err(|e| DevError::Runtime(format!("inspect failed: {e}")))?;

            let state = match snapshot.status {
                RuntimeStatus::Running => ContainerState::Running,
                _ => ContainerState::Stopped,
            };

            Ok(ContainerInfo {
                id: snapshot.configuration.id.clone(),
                name: snapshot.configuration.id.clone(),
                state,
                labels: snapshot.configuration.labels.clone(),
                image: snapshot.configuration.image.reference.clone(),
                ports: published_tcp_ports(&snapshot.configuration.published_ports),
            })
        })
    }

    fn list_containers(&self, label_filters: &[String]) -> BoxFut<'_, Vec<ContainerInfo>> {
        let label_filters = label_filters.to_vec();
        Box::pin(async move {
            let listing = self
                .client
                .list_all()
                .await
                .map_err(|e| DevError::Runtime(format!("list failed: {e}")))?;

            // Parse each "key=value" filter and require all to match (AND semantics).
            let parsed_filters: Vec<(&str, &str)> = label_filters
                .iter()
                .map(|f| f.split_once('=').unwrap_or((f.as_str(), "")))
                .collect();

            let mut result = Vec::new();
            for snap in listing.snapshots {
                if labels_match(&snap.configuration.labels, &parsed_filters) {
                    let state = match snap.status {
                        RuntimeStatus::Running => ContainerState::Running,
                        _ => ContainerState::Stopped,
                    };

                    result.push(ContainerInfo {
                        id: snap.configuration.id.clone(),
                        name: snap.configuration.id.clone(),
                        state,
                        labels: snap.configuration.labels.clone(),
                        image: snap.configuration.image.reference.clone(),
                        ports: published_tcp_ports(&snap.configuration.published_ports),
                    });
                }
            }

            report_undecodable_match(&listing.undecodable, &parsed_filters, result.len())?;

            Ok(result)
        })
    }

    fn image_exists(&self, _image: &str) -> BoxFut<'_, bool> {
        // Apple Containers doesn't have a local image store to query;
        // always return false so the build path runs.
        Box::pin(async { Ok(false) })
    }

    fn inspect_image_metadata(&self, image: &str) -> BoxFut<'_, ImageMetadata> {
        let image = image.to_string();
        Box::pin(async move {
            // Try to read cached OCI config for this image.
            let cached = read_cached_config(&image);
            if let Some(c) = cached {
                return Ok(ImageMetadata {
                    env: c.env,
                    container_user: c.user,
                    ..ImageMetadata::default()
                });
            }

            // Local images have no registry to query.
            if image.starts_with("localhost/") {
                return Ok(ImageMetadata::default());
            }

            // Not cached — attempt to fetch from registry.
            match fetch_and_cache_oci_config(&image).await {
                Ok(c) => Ok(ImageMetadata {
                    env: c.env.clone(),
                    container_user: c.user,
                    ..ImageMetadata::default()
                }),
                Err(_) => Ok(ImageMetadata::default()),
            }
        })
    }

    fn exec_piped(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[(String, SecretValue)],
        stdio: PipedStdio,
    ) -> BoxFut<'_, i32> {
        let id = id.to_string();
        let cmd = cmd.to_vec();
        let user = user.map(|u| u.to_string());
        let workdir = workdir.map(|d| d.to_string());
        let env = env_assignments(env);
        Box::pin(async move {
            self.exec_piped_impl(&id, &cmd, user.as_deref(), workdir.as_deref(), &env, stdio)
                .await
        })
    }

    fn container_env(&self, id: &str) -> BoxFut<'_, Vec<String>> {
        let id = id.to_string();
        Box::pin(async move {
            let snapshot = self
                .client
                .get(&id)
                .await
                .map_err(|e| DevError::Runtime(format!("inspect failed: {e}")))?;
            Ok(snapshot.configuration.init_process.environment)
        })
    }

    fn exec_attached(
        &self,
        _id: &str,
        _cmd: &[String],
        _user: Option<&str>,
    ) -> BoxFut<'_, AttachedExec> {
        Box::pin(async {
            Err(DevError::Runtime(
                "Port forwarding is not yet supported for Apple Containers".into(),
            ))
        })
    }

    fn container_logs(
        &self,
        id: &str,
        _follow: bool,
        _tail: Option<u32>,
    ) -> BoxFut<'_, Box<dyn tokio::io::AsyncRead + Send + Unpin>> {
        let id = id.to_string();
        Box::pin(async move {
            let (stdout_fd, stderr_fd) = self
                .client
                .logs(&id)
                .await
                .map_err(|e| DevError::Runtime(format!("container logs: {e}")))?;
            let stdout = log_fd_reader(stdout_fd)?;
            let stderr = log_fd_reader(stderr_fd)?;
            Ok(Box::new(tokio::io::AsyncReadExt::chain(stdout, stderr))
                as Box<dyn tokio::io::AsyncRead + Send + Unpin>)
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_published_tcp_ports_are_reported() {
        let publish = |host_port, container_port, protocol: &str| super::PublishPort {
            host_port,
            container_port,
            protocol: protocol.to_string(),
        };

        let ports =
            super::published_tcp_ports(&[publish(8080, 80, "tcp"), publish(5353, 53, "udp")]);

        assert_eq!(
            ports,
            vec![super::PortMapping {
                host: 8080,
                container: 80
            }]
        );
    }

    /// The init process argv mirrors Docker's Entrypoint + Cmd: the chain
    /// first, then the keep-alive, so `exec "$@"` wrappers keep the container up.
    #[test]
    fn init_process_argv_appends_keepalive_after_entrypoint_chain() {
        let chain = vec!["/init-a.sh".to_string(), "/init-b.sh".to_string()];
        let (exe, args) = super::init_process_argv(Some(&chain));
        assert_eq!(exe, "/init-a.sh");
        assert_eq!(args, ["/init-b.sh", "sleep", "infinity"]);

        let (exe, args) = super::init_process_argv(None);
        assert_eq!(exe, "sleep");
        assert_eq!(args, ["infinity"]);
    }

    use super::*;
    // Non-test code refers to these via fully-qualified paths, so they are not in
    // the module-level import that `use super::*` re-exports.
    use apple_container::models::{
        DnsInfo, NetworkInfo, NetworkOptions, Platform, UndecodableSnapshot,
    };
    use std::collections::HashMap;
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tempfile::TempDir;

    // ---- issue #4 regression coverage: the exec create → start → wait
    // sequence, driven against a stand-in daemon so it runs in CI ----

    /// The descriptors the daemon keeps once `create_process` has handed them
    /// over. XPC gives the real daemon its own copies, so the fake dups them
    /// and the caller's closes are observable exactly as they are in
    /// production.
    struct HeldStdio {
        stdin: Option<OwnedFd>,
        stdout: Option<OwnedFd>,
        stderr: Option<OwnedFd>,
    }

    /// Stand-in for the Apple Containers daemon's process API.
    ///
    /// It reproduces the daemon behaviour behind issue #4's hang: a wait that
    /// arrives after the process has exited is silently dropped and never
    /// answered.
    #[derive(Default)]
    struct FakeExecDaemon {
        calls: Mutex<Vec<&'static str>>,
        held: Mutex<Option<HeldStdio>>,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        exit_code: i32,
        /// What `start_process` refuses with, if it refuses at all.
        start_refusal: Option<&'static str>,
        /// What `create_process` refuses with, if it refuses at all.
        create_refusal: Option<&'static str>,
        created_terminal: AtomicBool,
        created_working_directory: Mutex<Option<String>>,
        created_stderr: AtomicBool,
        wait_fails: bool,
        /// Refuse the wait only once the process is running, so the failure
        /// lands on the caller's exit wait instead of on its start. The
        /// process is left running, as it is when a real wait breaks.
        wait_fails_after_the_start: bool,
        /// Run the process and never let it exit, as `yes` would not.
        never_exits: bool,
        /// Hold the wait's request back before it reaches the daemon, the way
        /// a contended blocking pool delays the thread carrying it.
        delay_wait_request: bool,
        stdin_reached_eof: AtomicBool,
        /// Set once `start_process` has run the process.
        started: AtomicBool,
        /// Set once `start_process` has run the process to completion.
        exited: AtomicBool,
        /// When set, `start_process` reads the held stdin to EOF into
        /// `stdin_received` instead of `wait_process` sampling it with
        /// `pipe_is_at_eof` — a fed payload cannot go through that probe
        /// without losing a byte of it. See `fed_through_stdin`.
        consumes_stdin: bool,
        /// What `start_process` read from stdin, when `consumes_stdin` is set.
        stdin_received: Mutex<Vec<u8>>,
        /// Every signal `kill_process` received, in order.
        signals: Mutex<Vec<i32>>,
        /// What `kill_process` refuses with, if it refuses at all.
        kill_refusal: Option<&'static str>,
        /// Record the signal and then never answer, as a wedged daemon would.
        kill_never_answers: bool,
        /// Signals the running process ignores.
        survives: Vec<i32>,
        /// The exit code a signal ended the process with.
        signal_exit_code: Mutex<Option<i32>>,
        /// Woken whenever the process exits, so a parked wait answers.
        exit_signalled: tokio::sync::Notify,
        /// The process exits with its output pipes still open, as when a
        /// child it left behind holds them.
        output_outlives_the_exit: bool,
    }

    fn dup_fd(fd: RawFd) -> OwnedFd {
        let duplicated = unsafe { libc::dup(fd) };
        assert!(duplicated >= 0, "the fake daemon must be able to dup {fd}");
        unsafe { OwnedFd::from_raw_fd(duplicated) }
    }

    fn write_fd(fd: &OwnedFd, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let written = unsafe { libc::write(fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
        assert_eq!(written, data.len() as isize, "fake daemon stdio write");
    }

    /// Whether every write end of a pipe has been closed.
    ///
    /// Nothing ever writes to an exec's stdin, so a process that does not see
    /// EOF here is a process that blocks forever.
    fn pipe_is_at_eof(fd: RawFd) -> bool {
        let mut watch = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut watch, 1, 2_000) } <= 0 {
            return false;
        }
        let mut byte = 0u8;
        unsafe { libc::read(fd, std::ptr::addr_of_mut!(byte).cast(), 1) == 0 }
    }

    /// A pipe to hand the daemon in place of a terminal, as `(read, write)`.
    ///
    /// The live smoke needs something it can read back what the pty relayed,
    /// which `/dev/null` is not.
    #[cfg(target_os = "macos")]
    fn terminal_pipe() -> (OwnedFd, OwnedFd) {
        let mut ends = [0 as RawFd; 2];
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0, "pipe");
        unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) }
    }

    /// Read from `fd` until `wanted` shows up or the budget runs out.
    ///
    /// Bounded on both ends: the daemon keeps its own copy of the write end, so
    /// waiting for EOF could park forever, and a relay that never happens has
    /// to fail the assertion rather than hang the smoke.
    #[cfg(target_os = "macos")]
    fn read_until(fd: &OwnedFd, wanted: &str, budget: std::time::Duration) -> String {
        let deadline = std::time::Instant::now() + budget;
        let mut seen = Vec::new();
        while std::time::Instant::now() < deadline {
            let mut watch = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            match unsafe { libc::poll(&mut watch, 1, 250) } {
                0 => continue,
                ready if ready < 0 => break,
                _ => {}
            }
            let mut buf = [0u8; 1024];
            let read = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if read <= 0 {
                break;
            }
            seen.extend_from_slice(&buf[..read as usize]);
            if String::from_utf8_lossy(&seen).contains(wanted) {
                break;
            }
        }
        String::from_utf8_lossy(&seen).into_owned()
    }

    impl FakeExecDaemon {
        fn producing(stdout: &str, stderr: &str, exit_code: i32) -> Self {
            Self {
                stdout: stdout.as_bytes().to_vec(),
                stderr: stderr.as_bytes().to_vec(),
                exit_code,
                ..Self::default()
            }
        }

        fn failing_start() -> Self {
            Self::refusing_the_start_with("start refused")
        }

        fn refusing_the_start_with(reason: &'static str) -> Self {
            Self {
                start_refusal: Some(reason),
                ..Self::default()
            }
        }

        fn refusing_the_create_with(reason: &'static str) -> Self {
            Self {
                create_refusal: Some(reason),
                ..Self::default()
            }
        }

        fn failing_wait() -> Self {
            Self {
                wait_fails: true,
                ..Self::default()
            }
        }

        /// Runs the process, then refuses its exit wait while it is still
        /// going — so nothing has closed the process's output pipes.
        fn failing_wait_on_a_running_process() -> Self {
            Self {
                wait_fails_after_the_start: true,
                ..Self::default()
            }
        }

        /// Produces `stdout` and then runs on forever, its pipes still open.
        fn producing_forever(stdout: &str) -> Self {
            Self {
                never_exits: true,
                ..Self::producing(stdout, "", 0)
            }
        }

        /// A process that is already running and has produced nothing, for
        /// driving the stop helper directly.
        fn running() -> Self {
            Self {
                started: AtomicBool::new(true),
                never_exits: true,
                ..Self::default()
            }
        }

        fn signals(&self) -> Vec<i32> {
            self.signals.lock().unwrap().clone()
        }

        /// Resolves when the process exits, touching no pipes.
        async fn exit_wait(&self) -> Result<i32, AppleContainerError> {
            loop {
                let notified = self.exit_signalled.notified();
                if self.exited.load(Ordering::SeqCst) {
                    let ended_by = *self.signal_exit_code.lock().unwrap();
                    return Ok(ended_by.unwrap_or(self.exit_code));
                }
                notified.await;
            }
        }

        fn end_process(&self) {
            self.exited.store(true, Ordering::SeqCst);
            if !self.output_outlives_the_exit {
                self.close_output();
            }
            self.exit_signalled.notify_waiters();
        }

        /// Produces output and exits, but its wait request is slow to reach
        /// the daemon.
        fn with_a_slow_wait_request(stdout: &str, exit_code: i32) -> Self {
            Self {
                delay_wait_request: true,
                ..Self::producing(stdout, "", exit_code)
            }
        }

        /// Reads its stdin to EOF in `start_process` and reports `exit_code`,
        /// instead of dropping stdin the way an unfed exec does.
        fn fed_through_stdin(exit_code: i32) -> Self {
            Self {
                consumes_stdin: true,
                exit_code,
                ..Self::default()
            }
        }

        /// Like `fed_through_stdin`, but the start is refused: the writer task
        /// is left holding a payload nothing will ever read.
        fn refusing_the_start_while_fed(reason: &'static str) -> Self {
            Self {
                consumes_stdin: true,
                start_refusal: Some(reason),
                ..Self::default()
            }
        }

        /// Whether the writer's end of the held stdin has been closed.
        ///
        /// For a process the daemon refused to start, nothing runs to
        /// consume the payload; the only way this reports EOF is if the
        /// writer's own end was aborted and dropped.
        fn stdin_drained_to_eof(&self) -> bool {
            let stdin_fd = {
                let held = self.held.lock().unwrap();
                held.as_ref()
                    .and_then(|h| h.stdin.as_ref())
                    .map(AsRawFd::as_raw_fd)
            };
            let Some(fd) = stdin_fd else {
                return true;
            };
            let mut buf = [0u8; 4096];
            loop {
                let mut watch = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                if unsafe { libc::poll(&mut watch, 1, 2_000) } <= 0 {
                    return false;
                }
                match unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) } {
                    0 => return true,
                    n if n < 0 => return false,
                    _ => continue,
                }
            }
        }

        fn record(&self, call: &'static str) {
            self.calls.lock().unwrap().push(call);
        }

        fn calls(&self) -> Vec<&'static str> {
            self.calls.lock().unwrap().clone()
        }

        /// Close the daemon's copies of the output pipes, as a process exiting
        /// does.
        fn close_output(&self) {
            if let Some(held) = self.held.lock().unwrap().as_mut() {
                held.stdout.take();
                held.stderr.take();
            }
        }

        /// Whether the caller still has the output pipes open.
        ///
        /// A write to a pipe whose read end is gone fails with `EPIPE` — Rust
        /// ignores `SIGPIPE`, so it is an error and not a signal — which is
        /// how the daemon's side of a released reader is visible from here.
        fn output_readers_attached(&self) -> bool {
            let held = self.held.lock().unwrap();
            let held = held.as_ref().expect("probe without create");
            [held.stdout.as_ref(), held.stderr.as_ref()]
                .into_iter()
                .flatten()
                .any(|end| {
                    let byte = 0u8;
                    let written =
                        unsafe { libc::write(end.as_raw_fd(), std::ptr::addr_of!(byte).cast(), 1) };
                    written == 1
                })
        }
    }

    impl ExecDaemon for FakeExecDaemon {
        fn create_process<'a>(
            &'a self,
            _container_id: &'a str,
            _process_id: &'a str,
            config: &'a ProcessConfiguration,
            stdin: RawFd,
            stdout: RawFd,
            stderr: Option<RawFd>,
        ) -> DaemonFut<'a, ()> {
            self.record("create");
            self.created_terminal
                .store(config.terminal, Ordering::SeqCst);
            *self.created_working_directory.lock().unwrap() =
                Some(config.working_directory.clone());
            self.created_stderr
                .store(stderr.is_some(), Ordering::SeqCst);
            *self.held.lock().unwrap() = Some(HeldStdio {
                stdin: Some(dup_fd(stdin)),
                stdout: Some(dup_fd(stdout)),
                stderr: stderr.map(dup_fd),
            });
            let refusal = self.create_refusal;
            Box::pin(async move {
                match refusal {
                    Some(reason) => Err(AppleContainerError::XpcError(reason.to_string())),
                    None => Ok(()),
                }
            })
        }

        /// Each request reaches the daemon when its future is polled, not when
        /// it is built, so the recorded call order is the order the daemon
        /// sees — which is the whole point of registering the wait first.
        fn start_process<'a>(
            &'a self,
            _container_id: &'a str,
            _process_id: &'a str,
        ) -> DaemonFut<'a, ()> {
            Box::pin(async move {
                self.record("start");
                if let Some(reason) = self.start_refusal {
                    return Err(AppleContainerError::XpcError(reason.to_string()));
                }
                if self.consumes_stdin {
                    let stdin_fd = {
                        let mut held = self.held.lock().unwrap();
                        held.as_mut().expect("start without create").stdin.take()
                    };
                    if let Some(stdin_fd) = stdin_fd {
                        // Async, not a blocking loop: on the current-thread
                        // test runtime a blocking read here would starve the
                        // writer task it is waiting on.
                        let mut reader = tokio::net::unix::pipe::Receiver::from_owned_fd(stdin_fd)
                            .expect("fake daemon must be able to watch its held stdin");
                        let mut received = Vec::new();
                        tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut received)
                            .await
                            .expect("fake daemon stdin read");
                        *self.stdin_received.lock().unwrap() = received;
                    }
                }
                {
                    let held = self.held.lock().unwrap();
                    let held = held.as_ref().expect("start without create");
                    if let Some(stdout) = held.stdout.as_ref() {
                        write_fd(stdout, &self.stdout);
                    }
                    if let Some(stderr) = held.stderr.as_ref() {
                        write_fd(stderr, &self.stderr);
                    }
                }
                self.started.store(true, Ordering::SeqCst);
                if self.wait_fails_after_the_start || self.never_exits {
                    // Still running: its pipes stay open, as they do for any
                    // process that has not exited yet.
                    return Ok(());
                }
                // The command runs to completion and exits, closing its pipes.
                self.end_process();
                Ok(())
            })
        }

        /// The signal fires where the real client's does: from inside the
        /// request, before it could be answered. A start that goes out ahead of
        /// it is a start the daemon can record an exit for before the wait
        /// lands — the ordering the real daemon drops on the floor.
        fn wait_process<'a>(
            &'a self,
            _container_id: &'a str,
            _process_id: &'a str,
            issued: tokio::sync::oneshot::Sender<()>,
        ) -> DaemonFut<'a, i32> {
            Box::pin(async move {
                if self.delay_wait_request {
                    // Whatever else is runnable gets to go first, exactly as a
                    // contended blocking pool would let it.
                    for _ in 0..64 {
                        tokio::task::yield_now().await;
                    }
                }
                // Recorded where the daemon would see it, which is also where
                // the caller is told the request is on its way.
                self.record("wait");
                let _ = issued.send(());
                // A fed payload takes this probe's one byte and reports
                // "not at EOF" while it is still in flight; `start_process`
                // reads the held stdin to completion for that case instead.
                if !self.consumes_stdin {
                    let at_eof = {
                        let held = self.held.lock().unwrap();
                        let held = held.as_ref().expect("wait without create");
                        let stdin = held.stdin.as_ref().expect("stdin held for the unfed path");
                        pipe_is_at_eof(stdin.as_raw_fd())
                    };
                    self.stdin_reached_eof.store(at_eof, Ordering::Relaxed);
                }
                if self.wait_fails {
                    return Err(AppleContainerError::XpcError("wait refused".to_string()));
                }
                if self.wait_fails_after_the_start {
                    // Answered only once the process is running, so the
                    // caller is past its start step when this fails.
                    return std::future::poll_fn(move |_| {
                        if self.started.load(Ordering::SeqCst) {
                            std::task::Poll::Ready(Err(AppleContainerError::XpcError(
                                "wait refused".to_string(),
                            )))
                        } else {
                            std::task::Poll::Pending
                        }
                    })
                    .await;
                }
                if self.exited.load(Ordering::SeqCst) {
                    // The exit is already recorded, so this is a wait the
                    // daemon drops: it is never answered.
                    std::future::pending::<()>().await;
                }
                // Answered once the process the caller starts behind it exits.
                self.exit_wait().await
            })
        }

        fn kill_process<'a>(
            &'a self,
            _container_id: &'a str,
            _process_id: &'a str,
            signal: i32,
        ) -> DaemonFut<'a, ()> {
            self.record("kill");
            self.signals.lock().unwrap().push(signal);
            if self.kill_never_answers {
                return Box::pin(std::future::pending());
            }
            if let Some(reason) = self.kill_refusal {
                return Box::pin(
                    async move { Err(AppleContainerError::XpcError(reason.to_string())) },
                );
            }
            // Closes nothing for a process that never started: the daemon
            // holds the copies it dup'd in `create_process` whether or not the
            // kill reaches anything, and a caller that waits for EOF there
            // waits forever. A running process that takes the signal exits
            // and closes its own pipes.
            let running =
                self.started.load(Ordering::SeqCst) && !self.exited.load(Ordering::SeqCst);
            if running && !self.survives.contains(&signal) {
                *self.signal_exit_code.lock().unwrap() = Some(128 + signal);
                self.end_process();
            }
            Box::pin(async { Ok(()) })
        }
    }

    fn exec_config() -> ProcessConfiguration {
        exec_process_config(
            &["echo".to_string(), "hello".to_string()],
            None,
            false,
            &ProcessDefaults {
                working_directory: "/tmp".to_string(),
                environment: Vec::new(),
            },
            None,
            &[],
        )
    }

    /// Run one captured exec, turning a hang into a failure.
    ///
    /// The stand-in daemon drops a late wait exactly as the real one does, so
    /// a regression that goes back to waiting after the start never finishes.
    /// The bound is generous: it only has to be shorter than the harness's
    /// patience, never shorter than a slow machine's exec.
    async fn bounded_exec(daemon: &FakeExecDaemon) -> Result<ExecResult, DevError> {
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            run_captured_process(daemon, "cid", &exec_config()),
        )
        .await
        .expect("exec must report the process's exit instead of hanging")
    }

    /// Run one fed captured exec, turning a hang into a failure exactly like
    /// `bounded_exec`.
    async fn bounded_fed_exec(
        daemon: &FakeExecDaemon,
        payload: Vec<u8>,
    ) -> Result<ExecResult, DevError> {
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            run_captured_process_with_input(daemon, "cid", &exec_config(), payload),
        )
        .await
        .expect("exec must report the process's exit instead of hanging")
    }

    /// The reported break: `create_process` registers a process but never runs
    /// it, so nothing writes to the output pipes and `dev exec` hangs. A
    /// create-only implementation fails here on the missing `start`.
    #[tokio::test]
    async fn exec_creates_then_starts_then_waits_for_the_process() {
        let daemon = FakeExecDaemon::producing("hello\n", "", 0);
        let result = bounded_exec(&daemon)
            .await
            .expect("a cooperating daemon must produce a result");

        assert_eq!(
            daemon.calls(),
            vec!["create", "wait", "start"],
            "a created process must also be started, with its exit wait already registered"
        );
        assert_eq!(result.stdout, "hello\n");
        assert_eq!(result.exit_code, 0);
    }

    /// The daemon never answers a `containerWait` that arrives after it has
    /// recorded the process's exit, and a short command exits before a wait
    /// sent after the start can land — that is the `dev up` lifecycle-hook and
    /// `dev exec` hang in issue #4. Registering the wait first is what makes a
    /// command that exits immediately still report its exit.
    #[tokio::test]
    async fn exec_registers_its_exit_wait_before_the_process_can_exit() {
        let daemon = FakeExecDaemon::producing("hello\n", "", 0);
        let result = bounded_exec(&daemon).await.expect("exec");

        assert_eq!(
            daemon.calls().iter().position(|c| *c == "wait"),
            Some(1),
            "the exit wait must be sent between the create and the start, got: {:?}",
            daemon.calls()
        );
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout, "hello\n");
    }

    /// Registering the wait means getting its *request* to the daemon first,
    /// not merely polling its future. Every request is a synchronous XPC send
    /// queued onto the blocking pool, so polling only queues it — under pool
    /// contention the start's thread can still issue first, the daemon records
    /// the exit before the wait lands, and the wait is dropped: the issue #4
    /// hang, back again. The start must wait for the wait to actually go out.
    #[tokio::test]
    async fn exec_holds_the_start_until_the_wait_request_has_gone_out() {
        let daemon = FakeExecDaemon::with_a_slow_wait_request("hello\n", 0);
        let result = bounded_exec(&daemon)
            .await
            .expect("a start must not overtake the wait it is registered behind");

        assert_eq!(
            daemon.calls(),
            vec!["create", "wait", "start"],
            "the daemon must see the wait before the start, got: {:?}",
            daemon.calls()
        );
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout, "hello\n");
    }

    /// The exit code was hardcoded to 0, so every failing lifecycle hook and
    /// every `dev exec` failure looked like success.
    #[tokio::test]
    async fn exec_reports_the_processes_real_exit_code_and_stderr() {
        let daemon = FakeExecDaemon::producing("", "oops\n", 7);
        let result = bounded_exec(&daemon)
            .await
            .expect("a cooperating daemon must produce a result");

        assert_eq!(result.exit_code, 7, "the real exit code must survive");
        assert_eq!(result.stderr, "oops\n");
        assert!(result.stdout.is_empty());
    }

    /// Nothing writes to an exec's stdin, so both of the caller's ends must be
    /// closed before the process runs — otherwise a command that reads stdin
    /// (`cat`, an `apt-get` prompt) blocks until the container dies.
    #[tokio::test]
    async fn exec_closes_stdin_so_the_process_sees_eof() {
        let daemon = FakeExecDaemon::producing("", "", 0);
        bounded_exec(&daemon).await.expect("exec");

        assert!(
            daemon.stdin_reached_eof.load(Ordering::Relaxed),
            "the process must see EOF on stdin while it is still running"
        );
    }

    /// A failed wait leaves a process running whose pipes the output readers
    /// are still blocked on, so it has to be killed rather than waited out.
    #[tokio::test]
    async fn exec_kills_the_process_when_waiting_fails() {
        let daemon = FakeExecDaemon::failing_wait();
        let err = bounded_exec(&daemon)
            .await
            .expect_err("a failed wait must surface as an error");

        assert!(
            format!("{err}").contains("exec wait failed"),
            "the error must name the failed step, got: {err}"
        );
        assert!(
            daemon.calls().contains(&"kill"),
            "a failed wait must stop the process, got: {:?}",
            daemon.calls()
        );
    }

    /// A start failure must not be reported as a successful command, and it
    /// leaves an exit wait already registered with the daemon: the process has
    /// to be torn down so that wait is answered rather than outstanding
    /// forever.
    #[tokio::test]
    async fn exec_surfaces_a_start_failure_and_stops_the_process() {
        let daemon = FakeExecDaemon::failing_start();
        let err = bounded_exec(&daemon)
            .await
            .expect_err("a failed start must surface as an error");

        assert!(
            format!("{err}").contains("exec start failed"),
            "the error must name the failed step, got: {err}"
        );
        assert!(
            daemon.calls().contains(&"kill"),
            "a failed start must stop the process, got: {:?}",
            daemon.calls()
        );
    }

    /// What a released reader looks like from the daemon's side, with the
    /// pipes closed afterwards so a regression fails this test instead of
    /// wedging the whole suite on a reader still parked on them.
    ///
    /// Polled, because macOS has no `pipe2`: a process another test spawns
    /// between `pipe()` and the `FD_CLOEXEC` fcntl inherits the read end and
    /// keeps it until it exits. A reader the code under test leaks never lets go.
    async fn readers_released(daemon: &FakeExecDaemon) -> bool {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut attached = daemon.output_readers_attached();
        while attached && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            attached = daemon.output_readers_attached();
        }
        daemon.close_output();
        !attached
    }

    /// A daemon that refuses the start never runs the process, so nothing ever
    /// closes the output pipes it dup'd: there is no process to exit, and a
    /// kill closes nothing. Readers left on those pipes outlive the failed
    /// command, and the tokio runtime waits for them as it shuts down — so
    /// `dev exec -- /nonexistent-binary` printed nothing and never exited, and
    /// `dev up`'s readiness diagnosis never reached the user.
    #[tokio::test]
    async fn a_refused_start_releases_the_output_readers() {
        let daemon = FakeExecDaemon::failing_start();

        let err = bounded_exec(&daemon)
            .await
            .expect_err("a failed start must surface as an error");

        assert!(
            format!("{err}").contains("exec start failed"),
            "the real error must propagate, got: {err}"
        );
        assert!(
            readers_released(&daemon).await,
            "a refused start must release its output readers, not leave them \
             on pipes the daemon still holds the write ends of"
        );
    }

    /// The same for the other failure path: the process is running, its exit
    /// wait breaks, and the kill that follows is no guarantee the daemon
    /// closes anything. The readers have to be given up on either way.
    #[tokio::test]
    async fn a_refused_wait_releases_the_output_readers() {
        // The process ignores the kill, so only a released reader can end this.
        let daemon = FakeExecDaemon {
            survives: vec![libc::SIGKILL],
            ..FakeExecDaemon::failing_wait_on_a_running_process()
        };

        let err = bounded_exec(&daemon)
            .await
            .expect_err("a failed wait must surface as an error");

        assert!(
            format!("{err}").contains("exec wait failed"),
            "the real error must propagate, got: {err}"
        );
        assert!(
            daemon.calls().contains(&"start"),
            "this must fail on the exit wait of a started process, got: {:?}",
            daemon.calls()
        );
        assert!(
            readers_released(&daemon).await,
            "a failed wait must release its output readers, not leave them on \
             the pipes of a process nothing has closed"
        );
    }

    // ---- piped exec ----

    type Stdin = Box<dyn tokio::io::AsyncRead + Send + Unpin>;

    /// Run one piped exec, turning a hang into a failure.
    async fn bounded_piped_exec(
        daemon: &FakeExecDaemon,
        stdin: Option<Stdin>,
    ) -> (Result<i32, DevError>, Vec<u8>, Vec<u8>) {
        let config = exec_config();
        crate::runtime::fake_daemon::run_captured_piped(
            std::time::Duration::from_secs(30),
            stdin,
            |stdio| run_piped_process(daemon, "cid", &config, stdio),
        )
        .await
    }

    async fn piped_exec_working_directory(workdir: Option<&str>) -> Option<String> {
        let daemon = FakeExecDaemon::producing("", "", 0);
        let cmd = vec!["pwd".to_string()];
        let defaults = defaults_in("/tmp");
        let (result, _, _) = crate::runtime::fake_daemon::run_captured_piped(
            std::time::Duration::from_secs(30),
            None,
            |stdio| run_piped_exec(&daemon, "cid", &defaults, &cmd, None, workdir, &[], stdio),
        )
        .await;
        assert_eq!(result.unwrap(), 0);
        daemon.created_working_directory.lock().unwrap().clone()
    }

    #[tokio::test]
    async fn a_piped_exec_runs_in_the_requested_working_directory() {
        assert_eq!(
            piped_exec_working_directory(Some("/workspaces/demo")).await,
            Some("/workspaces/demo".to_string())
        );
    }

    #[tokio::test]
    async fn a_piped_exec_without_a_workdir_keeps_the_containers_directory() {
        assert_eq!(
            piped_exec_working_directory(None).await,
            Some("/tmp".to_string())
        );
    }

    #[tokio::test]
    async fn a_piped_exec_keeps_stderr_off_stdout() {
        let daemon = FakeExecDaemon::producing("out", "err", 3);

        let (result, stdout, stderr) =
            bounded_piped_exec(&daemon, Some(Box::new(tokio::io::empty()))).await;

        assert_eq!(stdout, b"out");
        assert_eq!(stderr, b"err");
        assert_eq!(result.unwrap(), 3);
        assert!(daemon.created_stderr.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_piped_exec_forwards_stdin_through_to_eof() {
        let daemon = FakeExecDaemon::fed_through_stdin(0);

        let (result, _, _) = bounded_piped_exec(&daemon, Some(Box::new(&b"hello"[..]))).await;

        result.unwrap();
        assert_eq!(*daemon.stdin_received.lock().unwrap(), b"hello");
    }

    #[tokio::test]
    async fn a_piped_exec_without_stdin_closes_it_before_the_start() {
        let daemon = FakeExecDaemon::producing("", "", 0);

        let (result, _, _) = bounded_piped_exec(&daemon, None).await;

        result.unwrap();
        assert!(
            daemon.stdin_reached_eof.load(Ordering::Relaxed),
            "with no stdin to forward, the process must see EOF at once"
        );
    }

    #[tokio::test]
    async fn a_piped_exec_registers_its_wait_before_the_start() {
        let daemon = FakeExecDaemon::producing("", "", 0);

        let (result, _, _) = bounded_piped_exec(&daemon, Some(Box::new(tokio::io::empty()))).await;

        result.unwrap();
        assert_eq!(daemon.calls(), vec!["create", "wait", "start"]);
    }

    #[tokio::test]
    async fn a_piped_exec_does_not_wait_for_the_callers_stdin() {
        let daemon = FakeExecDaemon::producing("x", "", 0);
        let (never_ends, _held_open) = tokio::io::duplex(64);

        let (result, stdout, _) = bounded_piped_exec(&daemon, Some(Box::new(never_ends))).await;

        assert_eq!(stdout, b"x");
        assert_eq!(result.unwrap(), 0);
    }

    /// One piped exec with the given host streams, failing the test instead
    /// of hanging.
    async fn bounded_piped_exec_writing_to(
        daemon: &FakeExecDaemon,
        stdout: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
        stderr: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
    ) -> Result<i32, DevError> {
        bounded_piped_exec_with(daemon, stdout, stderr, None).await
    }

    async fn bounded_piped_exec_with(
        daemon: &FakeExecDaemon,
        stdout: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
        stderr: Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
        unrecorded: Option<UnrecordedRun>,
    ) -> Result<i32, DevError> {
        let stdio = PipedStdio {
            stdin: None,
            stdout,
            stderr,
            unrecorded,
        };
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            run_piped_process(daemon, "cid", &exec_config(), stdio),
        )
        .await
        .expect("a piped exec must finish instead of hanging")
    }

    /// A reader that went away while the exited process's output was being
    /// drained is still reported as that.
    #[tokio::test]
    async fn a_piped_exec_whose_reader_went_away_reports_it_after_the_exit() {
        let daemon = FakeExecDaemon::producing("out", "", 0);
        let (stdout, reader) = crate::runtime::fake_daemon::capture();
        drop(reader);

        let result =
            bounded_piped_exec_writing_to(&daemon, stdout, Box::new(tokio::io::sink())).await;

        assert!(
            matches!(&result, Err(DevError::HostOutputClosed(_))),
            "{result:?}"
        );
    }

    /// The same without a shell: the process was seen to exit, so the failed
    /// drain still leaves the run confirmed, and nothing is signalled.
    #[tokio::test]
    async fn an_unrecorded_drain_failure_after_the_exit_leaves_the_run_confirmed() {
        let daemon = FakeExecDaemon::producing("out", "", 0);
        let (stdout, reader) = crate::runtime::fake_daemon::capture();
        drop(reader);
        let (control, run) = crate::runtime::stop::unrecorded_run();

        let result =
            bounded_piped_exec_with(&daemon, stdout, Box::new(tokio::io::sink()), Some(run)).await;

        assert!(
            matches!(&result, Err(DevError::HostOutputClosed(_))),
            "{result:?}"
        );
        assert!(control.confirmed_stopped());
        assert!(daemon.signals().is_empty(), "{:?}", daemon.signals());
    }

    /// `dev exec -- yes | head -1`: the reader going away ends the exec
    /// although the process would never exit. The process is not killed:
    /// that is the caller's release, which lets its session's traps run.
    /// Its pipes are let go, so it meets a closed stdout of its own.
    #[tokio::test]
    async fn a_piped_exec_whose_reader_went_away_ends_without_waiting_for_the_exit() {
        let daemon = FakeExecDaemon::producing_forever("y\n");
        let (stdout, reader) = crate::runtime::fake_daemon::capture();
        drop(reader);

        let result =
            bounded_piped_exec_writing_to(&daemon, stdout, Box::new(tokio::io::sink())).await;

        assert!(
            matches!(&result, Err(DevError::HostOutputClosed(_))),
            "{result:?}"
        );
        assert!(!daemon.calls().contains(&"kill"), "{:?}", daemon.calls());
        assert!(readers_released(&daemon).await);
    }

    /// The same in an image without a shell, where nothing was recorded for
    /// the caller to hang up: the reader going away is told to the process as
    /// SIGPIPE, and the exit it causes is confirmed.
    #[tokio::test]
    async fn an_unrecorded_piped_exec_whose_reader_went_away_is_stopped_with_sigpipe() {
        let daemon = FakeExecDaemon::producing_forever("y\n");
        let (stdout, reader) = crate::runtime::fake_daemon::capture();
        drop(reader);
        let (control, run) = crate::runtime::stop::unrecorded_run();

        let result =
            bounded_piped_exec_with(&daemon, stdout, Box::new(tokio::io::sink()), Some(run)).await;

        assert!(
            matches!(&result, Err(DevError::HostOutputClosed(_))),
            "{result:?}"
        );
        assert_eq!(daemon.signals(), [libc::SIGPIPE]);
        assert!(control.confirmed_stopped());
    }

    #[tokio::test]
    async fn an_unrecorded_piped_exec_stops_with_the_signal_exec_asked_for() {
        let daemon = FakeExecDaemon::producing_forever("y\n");
        let (stdout, _reader) = crate::runtime::fake_daemon::capture();
        let (control, run) = crate::runtime::stop::unrecorded_run();
        control.request_stop(libc::SIGHUP);

        let result =
            bounded_piped_exec_with(&daemon, stdout, Box::new(tokio::io::sink()), Some(run)).await;

        let message = result.expect_err("a stopped run is an error").to_string();
        assert!(
            message.contains(&format!("stopped by signal {}", libc::SIGHUP)),
            "{message}"
        );
        assert_eq!(daemon.signals(), [libc::SIGHUP]);
        assert!(control.confirmed_stopped());
    }

    #[tokio::test]
    async fn an_unrecorded_piped_exec_that_dev_fails_is_stopped_with_sigterm() {
        let daemon = FakeExecDaemon::producing_forever("y\n");
        let stdout = Box::new(crate::runtime::fake_daemon::FailingWrites(
            std::io::ErrorKind::StorageFull,
        ));
        let (control, run) = crate::runtime::stop::unrecorded_run();

        let result =
            bounded_piped_exec_with(&daemon, stdout, Box::new(tokio::io::sink()), Some(run)).await;

        let message = result.expect_err("a failed relay is an error").to_string();
        assert!(message.contains("relay stdout"), "{message}");
        assert_eq!(daemon.signals(), [libc::SIGTERM]);
        assert!(control.confirmed_stopped());
    }

    /// Once the exit is seen the run is confirmed, but held until the output
    /// is drained, even while a grandchild holds it open: exec, signalled
    /// during the drain, waits for it rather than losing the trailing output.
    /// There is nothing left to signal.
    #[tokio::test(start_paused = true)]
    async fn an_unrecorded_piped_exec_holds_its_confirmed_run_through_the_drain() {
        let daemon = FakeExecDaemon {
            output_outlives_the_exit: true,
            ..FakeExecDaemon::producing("out", "", 3)
        };
        let (control, run) = crate::runtime::stop::unrecorded_run();
        let stdio = PipedStdio {
            stdin: None,
            stdout: Box::new(tokio::io::sink()),
            stderr: Box::new(tokio::io::sink()),
            unrecorded: Some(run),
        };
        let config = exec_config();
        let exec = run_piped_process(&daemon, "cid", &config, stdio);
        tokio::pin!(exec);

        let draining = tokio::time::timeout(std::time::Duration::from_secs(1), &mut exec).await;
        assert!(draining.is_err(), "{draining:?}");
        assert!(daemon.exited.load(Ordering::SeqCst));
        assert!(control.request_stop(libc::SIGTERM));
        assert!(control.confirmed_stopped());

        // The relays end on EOF, which a paused clock would race.
        tokio::time::resume();
        daemon.close_output();
        let finished = tokio::time::timeout(std::time::Duration::from_secs(10), exec)
            .await
            .expect("the drain must end once the output is closed");
        assert_eq!(finished.unwrap(), 3);
        assert!(daemon.signals().is_empty(), "{:?}", daemon.signals());
    }

    /// A grandchild that never lets go of the output: once exec asks for a
    /// stop, the drain gets one more grace and the run ends with the exit
    /// code, well inside exec's budget.
    #[tokio::test(start_paused = true)]
    async fn a_stop_after_the_exit_lets_a_held_drain_go_after_the_grace() {
        let daemon = FakeExecDaemon {
            output_outlives_the_exit: true,
            ..FakeExecDaemon::producing("out", "", 3)
        };
        let (control, run) = crate::runtime::stop::unrecorded_run();
        let stdio = PipedStdio {
            stdin: None,
            stdout: Box::new(tokio::io::sink()),
            stderr: Box::new(tokio::io::sink()),
            unrecorded: Some(run),
        };
        let config = exec_config();
        let exec = run_piped_process(&daemon, "cid", &config, stdio);
        tokio::pin!(exec);

        let draining = tokio::time::timeout(std::time::Duration::from_secs(1), &mut exec).await;
        assert!(draining.is_err(), "{draining:?}");
        assert!(daemon.exited.load(Ordering::SeqCst));
        let asked = tokio::time::Instant::now();
        assert!(control.request_stop(libc::SIGTERM));
        let finished = tokio::time::timeout(crate::session::RELEASE_BUDGET, exec)
            .await
            .expect("a stop must let the drain go");

        assert_eq!(finished.unwrap(), 3);
        assert_eq!(asked.elapsed(), STOP_GRACE);
        assert!(control.confirmed_stopped());
        assert!(daemon.signals().is_empty(), "{:?}", daemon.signals());
    }

    /// No exit wait is left to give, so the process gets the full grace after
    /// SIGTERM, then SIGKILL, and the exit is never seen.
    #[tokio::test]
    async fn an_unrecorded_piped_exec_whose_wait_fails_is_terminated_then_killed() {
        let daemon = FakeExecDaemon::failing_wait_on_a_running_process();
        let (control, run) = crate::runtime::stop::unrecorded_run();

        let result = bounded_piped_exec_with(
            &daemon,
            Box::new(tokio::io::sink()),
            Box::new(tokio::io::sink()),
            Some(run),
        )
        .await;

        let message = result.expect_err("a failed wait is an error").to_string();
        assert!(message.contains("piped exec wait failed"), "{message}");
        assert_eq!(daemon.signals(), [libc::SIGTERM, libc::SIGKILL]);
        assert!(!control.confirmed_stopped());
    }

    #[tokio::test]
    async fn a_piped_exec_refused_before_its_start_never_started() {
        let daemons = [
            (
                "a refused create",
                FakeExecDaemon::refusing_the_create_with("create refused"),
            ),
            ("a refused start", FakeExecDaemon::failing_start()),
            ("a refused wait", FakeExecDaemon::failing_wait()),
        ];
        for (kind, daemon) in daemons {
            let (result, _, _) = bounded_piped_exec(&daemon, None).await;

            let err = result.expect_err("the exec was refused");
            assert!(err.never_started(), "{kind}: {err:?}");
        }
    }

    #[tokio::test]
    async fn a_piped_exec_that_failed_after_its_start_is_not_marked() {
        let daemon = FakeExecDaemon::failing_wait_on_a_running_process();

        let (result, _, _) = bounded_piped_exec(&daemon, None).await;

        let err = result.expect_err("a failed wait is an error");
        assert!(!err.never_started(), "{err:?}");
    }

    /// The process never ran, so a gentler signal has nothing to clean up.
    #[tokio::test]
    async fn an_unrecorded_refused_start_is_killed_at_once() {
        let daemon = FakeExecDaemon::failing_start();
        let (control, run) = crate::runtime::stop::unrecorded_run();

        let result = bounded_piped_exec_with(
            &daemon,
            Box::new(tokio::io::sink()),
            Box::new(tokio::io::sink()),
            Some(run),
        )
        .await;

        assert!(result.is_err(), "{result:?}");
        assert_eq!(daemon.signals(), [libc::SIGKILL]);
        assert!(readers_released(&daemon).await);
        assert!(!control.confirmed_stopped());
    }

    #[tokio::test]
    async fn a_recorded_piped_exec_is_never_signalled_on_its_endings() {
        let gone = FakeExecDaemon::producing_forever("y\n");
        let (stdout, reader) = crate::runtime::fake_daemon::capture();
        drop(reader);
        let result =
            bounded_piped_exec_writing_to(&gone, stdout, Box::new(tokio::io::sink())).await;
        assert!(matches!(&result, Err(DevError::HostOutputClosed(_))));
        assert!(gone.signals().is_empty(), "{:?}", gone.signals());

        let full = FakeExecDaemon::producing_forever("y\n");
        let stdout = Box::new(crate::runtime::fake_daemon::FailingWrites(
            std::io::ErrorKind::StorageFull,
        ));
        let result =
            bounded_piped_exec_writing_to(&full, stdout, Box::new(tokio::io::sink())).await;
        assert!(result.is_err());
        assert!(full.signals().is_empty(), "{:?}", full.signals());
    }

    #[tokio::test]
    async fn a_recorded_piped_wait_failure_still_kills_once() {
        let daemon = FakeExecDaemon::failing_wait_on_a_running_process();

        let result = bounded_piped_exec_writing_to(
            &daemon,
            Box::new(tokio::io::sink()),
            Box::new(tokio::io::sink()),
        )
        .await;

        assert!(result.is_err(), "{result:?}");
        assert_eq!(daemon.signals(), [libc::SIGKILL]);
    }

    /// Runs the stop helper against a fake and returns what it saw with the
    /// virtual time it took.
    async fn stop_with(daemon: &FakeExecDaemon, signal: i32) -> (StopOutcome, std::time::Duration) {
        let wait = daemon.exit_wait();
        tokio::pin!(wait);
        let began = tokio::time::Instant::now();
        let outcome = stop_unrecorded_process(daemon, "cid", "pid", signal, Some(wait)).await;
        (outcome, began.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_the_process_obeys_needs_no_sigkill() {
        let daemon = FakeExecDaemon::running();

        let (outcome, elapsed) = stop_with(&daemon, libc::SIGTERM).await;

        assert_eq!(daemon.signals(), [libc::SIGTERM]);
        assert!(outcome.exit_seen);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert!(elapsed < STOP_GRACE, "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_escalates_to_sigkill_after_the_grace() {
        let daemon = FakeExecDaemon {
            survives: vec![libc::SIGTERM],
            ..FakeExecDaemon::running()
        };

        let (outcome, elapsed) = stop_with(&daemon, libc::SIGTERM).await;

        assert_eq!(daemon.signals(), [libc::SIGTERM, libc::SIGKILL]);
        assert!(outcome.exit_seen);
        assert_eq!(elapsed, STOP_GRACE);
        assert_eq!(STOP_GRACE, std::time::Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_kill_is_reported_and_unconfirmed() {
        let daemon = FakeExecDaemon {
            kill_refusal: Some("no such process"),
            ..FakeExecDaemon::running()
        };

        let (outcome, elapsed) = stop_with(&daemon, libc::SIGTERM).await;

        assert!(!outcome.exit_seen);
        assert_eq!(outcome.warnings.len(), 2, "{:?}", outcome.warnings);
        for (warning, signal) in outcome.warnings.iter().zip([libc::SIGTERM, libc::SIGKILL]) {
            assert!(warning.contains(&signal.to_string()), "{warning}");
            assert!(warning.contains("no such process"), "{warning}");
        }
        assert_eq!(elapsed, 2 * STOP_GRACE);
    }

    /// A kill refused because the process had already gone is explained by
    /// the exit the stop then sees.
    #[tokio::test(start_paused = true)]
    async fn a_refused_kill_is_not_reported_once_the_exit_is_seen() {
        let daemon = FakeExecDaemon {
            kill_refusal: Some("no such process"),
            ..FakeExecDaemon::running()
        };
        daemon.end_process();

        let (outcome, elapsed) = stop_with(&daemon, libc::SIGTERM).await;

        assert_eq!(daemon.signals(), [libc::SIGTERM]);
        assert!(outcome.exit_seen);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(elapsed, std::time::Duration::ZERO);
    }

    fn process_stop<'a>(
        daemon: &'a FakeExecDaemon,
        warn: &'a (dyn Fn(Vec<String>) + Sync),
    ) -> ProcessStop<'a> {
        ProcessStop {
            daemon,
            id: "cid",
            process_id: "pid",
            warn,
        }
    }

    /// A warning sink that keeps what a stop reports.
    fn keeping(warned: &Mutex<Vec<String>>) -> impl Fn(Vec<String>) + Sync + '_ {
        move |warnings| warned.lock().unwrap().extend(warnings)
    }

    fn ignoring_warnings(_: Vec<String>) {}

    fn refusing_kills() -> FakeExecDaemon {
        FakeExecDaemon {
            kill_refusal: Some("no such process"),
            ..FakeExecDaemon::running()
        }
    }

    /// Pumps with nothing to relay, for driving the wait helper directly.
    struct NoPumps;

    impl ExecPumps for NoPumps {
        async fn released(self) {}

        async fn output_failed(&mut self) -> DevError {
            std::future::pending().await
        }
    }

    /// `dev exec nosuchcmd`, or the captured `/bin/sh` probe on a shell-less
    /// image: the kill that cleans up a process that never ran is expected to
    /// be refused, so it is not reported, recorded or not.
    #[tokio::test(start_paused = true)]
    async fn abandoning_a_process_that_never_started_reports_nothing() {
        for unrecorded in [false, true] {
            let daemon = refusing_kills();
            let (_control, run) = crate::runtime::stop::unrecorded_run();
            let warned = Mutex::new(Vec::new());
            let warn = keeping(&warned);

            process_stop(&daemon, &warn)
                .abandon(unrecorded.then_some(&run), Abandoned::NeverStarted)
                .await;

            assert_eq!(daemon.signals(), [libc::SIGKILL]);
            let warned = warned.lock().unwrap().clone();
            assert!(warned.is_empty(), "unrecorded {unrecorded}: {warned:?}");
        }
    }

    /// Only the refusal is expected of that kill: one the daemon never answers
    /// is given up on and said so.
    #[tokio::test(start_paused = true)]
    async fn abandoning_a_process_that_never_started_reports_a_kill_that_timed_out() {
        let daemon = FakeExecDaemon {
            kill_never_answers: true,
            ..FakeExecDaemon::running()
        };
        let (control, run) = crate::runtime::stop::unrecorded_run();
        let warned = Mutex::new(Vec::new());
        let warn = keeping(&warned);
        let began = tokio::time::Instant::now();

        process_stop(&daemon, &warn)
            .abandon(Some(&run), Abandoned::NeverStarted)
            .await;

        assert_eq!(began.elapsed(), STOP_CALL_BUDGET);
        assert_eq!(daemon.signals(), [libc::SIGKILL]);
        let warned = warned.lock().unwrap().clone();
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert!(warned[0].contains("gave up"), "{warned:?}");
        assert!(!control.confirmed_stopped());
    }

    /// A failed exit wait leaves a process that did start, so a refused kill
    /// of it is reported, recorded or not.
    #[tokio::test(start_paused = true)]
    async fn a_refused_kill_after_a_failed_wait_is_reported() {
        let cases = [
            (false, vec![libc::SIGKILL]),
            (true, vec![libc::SIGTERM, libc::SIGKILL]),
        ];
        for (unrecorded, sent) in cases {
            let daemon = refusing_kills();
            let (_control, mut run) = crate::runtime::stop::unrecorded_run();
            let warned = Mutex::new(Vec::new());
            let warn = keeping(&warned);
            let failed = std::future::ready(Err(AppleContainerError::XpcError("gone".into())));
            tokio::pin!(failed);

            let ended = process_stop(&daemon, &warn)
                .wait_for_exit(failed, NoPumps, unrecorded.then_some(&mut run), "exec")
                .await;

            assert!(ended.is_err());
            assert_eq!(daemon.signals(), sent);
            let warned = warned.lock().unwrap().clone();
            assert_eq!(warned.len(), sent.len(), "{warned:?}");
            for (warning, signal) in warned.iter().zip(sent) {
                assert!(warning.contains(&format!("signal {signal}")), "{warning}");
                assert!(warning.contains("no such process"), "{warning}");
            }
        }
    }

    /// Runs an unrecorded `-it` run's grace against `daemon`'s exit wait,
    /// alongside `meanwhile`, returning how it ended, what it warned, and the
    /// virtual time it took.
    async fn grace_with(
        daemon: &FakeExecDaemon,
        run: &mut UnrecordedRun,
        meanwhile: impl std::future::Future<Output = ()>,
    ) -> (Result<i32, DevError>, Vec<String>, std::time::Duration) {
        let warned = Mutex::new(Vec::new());
        let warn = keeping(&warned);
        let wait = daemon.exit_wait();
        tokio::pin!(wait);
        let began = tokio::time::Instant::now();
        let stop = process_stop(daemon, &warn);
        let (ended, ()) = tokio::join!(stop.unrecorded_grace(run, wait), meanwhile);
        let elapsed = began.elapsed();
        let warned = warned.lock().unwrap().clone();
        (ended, warned, elapsed)
    }

    const ASKED_AT: std::time::Duration = std::time::Duration::from_secs(2);

    /// The `-it` grace after a relay ended still holds the run, so a stop exec
    /// asks for there is carried out at once, and its exit confirmed.
    #[tokio::test(start_paused = true)]
    async fn a_stop_asked_for_during_the_interactive_grace_is_carried_out() {
        let daemon = FakeExecDaemon::running();
        let (control, mut run) = crate::runtime::stop::unrecorded_run();
        let asks = async {
            tokio::time::sleep(ASKED_AT).await;
            control.request_stop(libc::SIGHUP);
        };

        let (ended, warned, elapsed) = grace_with(&daemon, &mut run, asks).await;

        let message = ended.expect_err("a stopped run is an error").to_string();
        assert!(message.contains("stopped by signal 1"), "{message}");
        assert_eq!(daemon.signals(), [libc::SIGHUP]);
        assert!(control.confirmed_stopped());
        assert!(warned.is_empty(), "{warned:?}");
        assert_eq!(elapsed, ASKED_AT);
        assert!(ASKED_AT < TERMINATION_GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn an_exit_within_the_interactive_grace_is_confirmed() {
        let daemon = FakeExecDaemon::running();
        let (control, mut run) = crate::runtime::stop::unrecorded_run();
        let exits = async {
            tokio::time::sleep(ASKED_AT).await;
            daemon.end_process();
        };

        let (ended, warned, elapsed) = grace_with(&daemon, &mut run, exits).await;

        assert_eq!(ended.unwrap(), 0);
        assert!(control.confirmed_stopped());
        assert!(daemon.signals().is_empty(), "{:?}", daemon.signals());
        assert!(warned.is_empty(), "{warned:?}");
        assert_eq!(elapsed, ASKED_AT);
    }

    /// The kill when the grace runs out watches for the exit, so one that
    /// works is confirmed and reported the way a shell reports a signalled
    /// child.
    #[tokio::test(start_paused = true)]
    async fn a_kill_after_the_interactive_grace_that_sees_the_exit_confirms_it() {
        let daemon = FakeExecDaemon::running();
        let (control, mut run) = crate::runtime::stop::unrecorded_run();

        let (ended, warned, elapsed) = grace_with(&daemon, &mut run, async {}).await;

        assert_eq!(ended.unwrap(), 128 + libc::SIGTERM);
        assert_eq!(daemon.signals(), [libc::SIGKILL]);
        assert!(control.confirmed_stopped());
        assert!(warned.is_empty(), "{warned:?}");
        assert_eq!(elapsed, TERMINATION_GRACE);
    }

    /// A kill whose exit is never seen confirms nothing, and the run is `dev`
    /// failing on a command that may still be running, not a status.
    #[tokio::test(start_paused = true)]
    async fn a_kill_after_the_interactive_grace_confirms_nothing() {
        let daemon = FakeExecDaemon {
            survives: vec![libc::SIGKILL],
            ..FakeExecDaemon::running()
        };
        let (control, mut run) = crate::runtime::stop::unrecorded_run();

        let (ended, warned, elapsed) = grace_with(&daemon, &mut run, async {}).await;

        let failed = ended.expect_err("an unseen kill is a dev failure");
        assert!(DevError::may_have_started(&Err::<i32, _>(failed)));
        assert_eq!(daemon.signals(), [libc::SIGKILL]);
        assert!(!control.confirmed_stopped());
        assert!(warned.is_empty(), "{warned:?}");
        assert_eq!(elapsed, TERMINATION_GRACE + STOP_GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn the_kill_after_the_interactive_grace_is_bounded() {
        let daemon = FakeExecDaemon {
            kill_never_answers: true,
            ..FakeExecDaemon::running()
        };
        let (control, mut run) = crate::runtime::stop::unrecorded_run();

        let grace = grace_with(&daemon, &mut run, async {});
        let (ended, warned, elapsed) =
            tokio::time::timeout(TERMINATION_GRACE + crate::session::RELEASE_BUDGET, grace)
                .await
                .expect("the kill must be bounded");

        let failed = ended.expect_err("an unseen kill is a dev failure");
        assert!(DevError::may_have_started(&Err::<i32, _>(failed)));
        assert!(!control.confirmed_stopped());
        assert_eq!(warned.len(), 1, "{warned:?}");
        assert!(warned[0].contains("gave up"), "{warned:?}");
        assert_eq!(elapsed, TERMINATION_GRACE + STOP_CALL_BUDGET + STOP_GRACE);
    }

    /// The `-it` exit arm and a grace that sees the exit both go through here:
    /// the exit seen is what confirms the run.
    #[tokio::test]
    async fn an_interactive_exit_confirms_an_unrecorded_run() {
        let daemon = FakeExecDaemon::running();
        let (control, run) = crate::runtime::stop::unrecorded_run();

        let ended = process_stop(&daemon, &ignoring_warnings)
            .interactive_exit(Some(&run), Ok(3))
            .await;

        assert_eq!(ended.unwrap(), 3);
        assert!(control.confirmed_stopped());
        assert!(daemon.signals().is_empty(), "{:?}", daemon.signals());
    }

    /// `dev exec -t` whose exit wait fails: nothing is left to wait on, so an
    /// unrecorded run is terminated then killed, unconfirmed, and a recorded
    /// one is left to the session release.
    #[tokio::test(start_paused = true)]
    async fn an_interactive_wait_failure_stops_only_an_unrecorded_run() {
        let failed = || Err(AppleContainerError::XpcError("wait refused".to_string()));
        let daemon = FakeExecDaemon::running();
        let (control, run) = crate::runtime::stop::unrecorded_run();

        let ended = process_stop(&daemon, &ignoring_warnings)
            .interactive_exit(Some(&run), failed())
            .await;

        let message = ended.expect_err("a failed wait is an error").to_string();
        assert!(
            message.contains("exec_interactive wait failed"),
            "{message}"
        );
        assert_eq!(daemon.signals(), [libc::SIGTERM, libc::SIGKILL]);
        assert!(!control.confirmed_stopped());

        let recorded = FakeExecDaemon::running();
        let ended = process_stop(&recorded, &ignoring_warnings)
            .interactive_exit(None, failed())
            .await;
        assert!(ended.is_err());
        assert!(recorded.signals().is_empty(), "{:?}", recorded.signals());
    }

    #[tokio::test(start_paused = true)]
    async fn a_kill_the_daemon_never_answers_is_given_up_on_within_the_release_budget() {
        let daemon = FakeExecDaemon {
            kill_never_answers: true,
            ..FakeExecDaemon::running()
        };

        let (outcome, elapsed) = tokio::time::timeout(
            crate::session::RELEASE_BUDGET * 2,
            stop_with(&daemon, libc::SIGTERM),
        )
        .await
        .expect("the stop must be bounded");

        assert_eq!(daemon.signals(), [libc::SIGTERM, libc::SIGKILL]);
        assert!(!outcome.exit_seen);
        let gave_up = outcome
            .warnings
            .iter()
            .filter(|w| w.contains("gave up"))
            .count();
        assert_eq!(gave_up, 2, "{:?}", outcome.warnings);
        assert_eq!(elapsed, 2 * (STOP_CALL_BUDGET + STOP_GRACE));
        assert!(elapsed < crate::session::RELEASE_BUDGET);
    }

    /// `dev exec -- yes > file` on a full disk: any failure to relay stdout
    /// ends the wait as `dev` failing, naming the stream, rather than
    /// leaving it on an exit that never comes.
    #[tokio::test]
    async fn a_piped_exec_whose_stdout_write_fails_ends_with_an_error_naming_the_stream() {
        let daemon = FakeExecDaemon::producing_forever("y\n");
        let stdout = Box::new(crate::runtime::fake_daemon::FailingWrites(
            std::io::ErrorKind::StorageFull,
        ));

        let result =
            bounded_piped_exec_writing_to(&daemon, stdout, Box::new(tokio::io::sink())).await;

        let message = result.expect_err("a failed relay is an error").to_string();
        assert!(message.contains("relay stdout"), "{message}");
        assert!(!daemon.calls().contains(&"kill"), "{:?}", daemon.calls());
    }

    /// `dev shell` ends on the process's own status whatever ended its relay,
    /// so its caller still releases its session; a `dev exec -t` relay error
    /// ends at once.
    #[test]
    fn a_raw_relay_error_ends_at_once_and_a_shell_relay_awaits_the_exit() {
        let closed = || {
            Err(DevError::HostOutputClosed(
                std::io::ErrorKind::BrokenPipe.into(),
            ))
        };
        let refused_key = || Err(DevError::Io(std::io::ErrorKind::BrokenPipe.into()));

        let raw = relay_ended(closed(), KeyHandling::Raw);
        let raw_key = relay_ended(refused_key(), KeyHandling::Raw);
        let raw_eof = relay_ended(Ok(RelayEnd::OutputClosed), KeyHandling::Raw);
        let raw_stdin = relay_ended(Ok(RelayEnd::StdinClosed), KeyHandling::Raw);
        let shell = relay_ended(closed(), KeyHandling::Rewrite);
        let shell_key = relay_ended(refused_key(), KeyHandling::Rewrite);

        assert!(
            matches!(raw, RelayEnded::EndNow(DevError::HostOutputClosed(_))),
            "{raw:?}"
        );
        assert!(
            matches!(raw_key, RelayEnded::EndNow(DevError::Io(_))),
            "{raw_key:?}"
        );
        assert!(
            matches!(raw_eof, RelayEnded::AwaitExit(None)),
            "{raw_eof:?}"
        );
        assert!(
            matches!(raw_stdin, RelayEnded::AwaitExit(None)),
            "{raw_stdin:?}"
        );
        assert!(
            matches!(
                shell,
                RelayEnded::AwaitExit(Some(DevError::HostOutputClosed(_)))
            ),
            "{shell:?}"
        );
        assert!(
            matches!(shell_key, RelayEnded::AwaitExit(Some(DevError::Io(_)))),
            "{shell_key:?}"
        );
    }

    #[test]
    fn an_interactive_exit_reports_the_status_or_names_the_failed_wait() {
        assert!(matches!(interactive_exit(Ok(3)), Ok(3)));

        let failed = interactive_exit(Err(AppleContainerError::XpcError("gone".into())));

        match failed {
            Err(DevError::Runtime(m)) => {
                assert!(m.contains("exec_interactive wait failed"), "{m}");
                assert!(m.contains("gone"), "{m}");
            }
            other => panic!("expected a runtime error, got {other:?}"),
        }
    }

    /// As on Docker, a host stderr nobody reads neither ends the command nor
    /// changes its status.
    #[tokio::test]
    async fn a_piped_exec_whose_stderr_reader_went_away_still_reports_the_exit_code() {
        let daemon = FakeExecDaemon::producing("out", "err", 3);
        let (stdout, stdout_seen) = crate::runtime::fake_daemon::capture();
        let (stderr, stderr_reader) = crate::runtime::fake_daemon::capture();
        drop(stderr_reader);

        let result = bounded_piped_exec_writing_to(&daemon, stdout, stderr).await;

        assert_eq!(result.unwrap(), 3);
        assert_eq!(
            crate::runtime::fake_daemon::read_captured(stdout_seen).await,
            b"out"
        );
    }

    #[tokio::test]
    async fn a_refused_piped_start_releases_everything() {
        let daemon = FakeExecDaemon::failing_start();

        let (result, _, _) = bounded_piped_exec(&daemon, Some(Box::new(tokio::io::empty()))).await;

        let err = result.expect_err("a refused start must surface as an error");
        assert!(
            format!("{err}").contains("piped exec start failed"),
            "the real error must propagate, got: {err}"
        );
        assert!(
            readers_released(&daemon).await,
            "a refused start must release its relays, not leave them on pipes the daemon holds"
        );
    }

    // ---- Decision 8: captured exec with a fed stdin payload (paste-bridge
    // copy-in) ----

    /// A payload well above any pipe buffer, with a distinctive head and tail
    /// so a truncation or a dropped byte shows up without dumping 256 KiB.
    fn fed_stdin_payload() -> Vec<u8> {
        let mut payload = vec![b'x'; 256 * 1024];
        payload[..5].copy_from_slice(b"head-");
        let tail_start = payload.len() - 5;
        payload[tail_start..].copy_from_slice(b"-tail");
        payload
    }

    /// The copy-in exec's `cat` must see every byte and then EOF, or it exits
    /// 0 with a truncated file. Fails if the write end is dropped before the
    /// start (received is empty), if the sender is never dropped
    /// (`read_to_end` never returns and the 30 s bound trips), or if the
    /// payload is written synchronously before the start (the pipe fills and
    /// the bound trips).
    #[tokio::test]
    async fn a_fed_exec_delivers_the_whole_payload_before_stdin_reaches_eof() {
        let payload = fed_stdin_payload();
        let daemon = FakeExecDaemon::fed_through_stdin(0);

        let result = bounded_fed_exec(&daemon, payload.clone())
            .await
            .expect("a cooperating daemon must produce a result");

        assert_eq!(result.exit_code, 0, "the fed process must report success");
        assert_eq!(
            daemon.calls(),
            vec!["create", "wait", "start"],
            "the stdin writer must not disturb the create/wait/start ordering, got: {:?}",
            daemon.calls()
        );
        let received = daemon.stdin_received.lock().unwrap();
        assert!(
            *received == payload,
            "the daemon received {} bytes, expected {}",
            received.len(),
            payload.len()
        );
    }

    /// Feeding stdin adds a task in front of the start, which must not let
    /// the start overtake the wait (issue #4). Fails if the fed path
    /// reorders the registration.
    #[tokio::test]
    async fn a_fed_exec_still_registers_its_wait_before_the_start() {
        let daemon = FakeExecDaemon {
            delay_wait_request: true,
            ..FakeExecDaemon::fed_through_stdin(0)
        };

        let result = bounded_fed_exec(&daemon, fed_stdin_payload())
            .await
            .expect("a start must not overtake the wait it is registered behind");

        assert_eq!(
            daemon.calls(),
            vec!["create", "wait", "start"],
            "the daemon must see the wait before the start even while stdin is \
             being fed, got: {:?}",
            daemon.calls()
        );
        assert_eq!(result.exit_code, 0);
    }

    /// The unfed `dev exec` path must keep its EOF-before-start guarantee
    /// through the new fed variant. Fails if the empty payload takes the
    /// feeding branch (the probe then never sees EOF).
    #[tokio::test]
    async fn an_empty_payload_still_closes_stdin_before_the_start() {
        let daemon = FakeExecDaemon::producing("", "", 0);

        bounded_fed_exec(&daemon, Vec::new()).await.expect("exec");

        assert!(
            daemon.stdin_reached_eof.load(Ordering::Relaxed),
            "an empty payload must still close stdin before the start, so the \
             process sees EOF on it"
        );
    }

    /// A payload larger than the pipe buffer for a process the daemon never
    /// starts leaves the writer parked on a full pipe; `or_abandon` must
    /// unwind it, or the runtime waits on that task at shutdown and
    /// `dev shell` cannot exit after a failed paste. Fails (or hangs, which
    /// is why this is bounded) if the writer is a blocking thread or is not
    /// aborted — the drain would then find data and time out, never EOF.
    #[tokio::test]
    async fn a_refused_start_aborts_the_stdin_writer_instead_of_wedging_it() {
        let daemon = FakeExecDaemon::refusing_the_start_while_fed("start refused");

        let err = bounded_fed_exec(&daemon, fed_stdin_payload())
            .await
            .expect_err("a refused start must surface as an error");

        assert!(
            format!("{err}").contains("exec start failed"),
            "the real error must propagate, got: {err}"
        );
        assert!(
            daemon.calls().contains(&"kill"),
            "a refused start must still be killed, got: {:?}",
            daemon.calls()
        );
        assert!(
            readers_released(&daemon).await,
            "a refused start must release its output readers"
        );
        assert!(
            daemon.stdin_drained_to_eof(),
            "the writer's end of stdin must be closed after a refused start, \
             or the pipe never reaches EOF"
        );
    }

    /// The paste bridge turns a failed `mkdir`/`cat` into a message with the
    /// exit code and stderr, so the fed variant must surface both. Fails if
    /// the writer's outcome is allowed to mask the process's result.
    #[tokio::test]
    async fn a_fed_exec_reports_a_nonzero_exit_with_its_stderr() {
        let daemon = FakeExecDaemon {
            stderr: b"mkdir: permission denied\n".to_vec(),
            exit_code: 1,
            ..FakeExecDaemon::fed_through_stdin(1)
        };

        let result = bounded_fed_exec(&daemon, fed_stdin_payload())
            .await
            .expect("a cooperating daemon must still produce a result on failure");

        assert_eq!(
            result.exit_code, 1,
            "the process's real exit code must survive the fed path"
        );
        assert_eq!(
            result.stderr, "mkdir: permission denied\n",
            "the process's real stderr must survive the fed path"
        );
    }

    /// A daemon whose stop fails until its stale process records are gone.
    ///
    /// Models what one refused exec leaves behind: `containerCreateProcess`
    /// registered a process the guest never accepted, so the stop handler's
    /// delete of it fails with `invalidState` — and the failed stop is what
    /// discards the record, so the next attempt gets through.
    struct FakeStopDaemon {
        refusals_left: std::sync::Mutex<usize>,
        attempts: AtomicUsize,
    }

    impl FakeStopDaemon {
        fn refusing(refusals: usize) -> Self {
            Self {
                refusals_left: std::sync::Mutex::new(refusals),
                attempts: AtomicUsize::new(0),
            }
        }

        fn attempts(&self) -> usize {
            self.attempts.load(Ordering::SeqCst)
        }
    }

    impl StopDaemon for FakeStopDaemon {
        fn stop<'a>(&'a self, _container_id: &'a str) -> DaemonFut<'a, ()> {
            Box::pin(async move {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                let mut left = self.refusals_left.lock().unwrap();
                if *left == 0 {
                    return Ok(());
                }
                *left -= 1;
                Err(AppleContainerError::XpcError(
                    "failed to delete process (cause: deleteProcess: invalidState: \
                     'exec exec-4040-9 does not exist in container')"
                        .to_string(),
                ))
            })
        }
    }

    /// One refused `dev exec` — or one refused readiness probe — leaves a
    /// process record the daemon's stop handler then chokes on, so `dev down
    /// --remove` reported the container as still running and refused to remove
    /// it. The failed stop clears the record, so the stop behind it must be
    /// made rather than the failure reported.
    #[tokio::test]
    async fn a_stop_refused_over_a_stale_process_record_is_retried() {
        let daemon = FakeStopDaemon::refusing(1);

        stop_past_stale_process_records(&daemon, "vsc-workspace")
            .await
            .expect("the stop behind the one that cleared the record must be made");

        assert_eq!(
            daemon.attempts(),
            2,
            "the refusal must be retried exactly once"
        );
    }

    /// The retry is not a way to swallow a stop that genuinely cannot happen:
    /// a daemon refusing both attempts still fails, and both refusals are
    /// reported so the real cause is not replaced by the retry's.
    #[tokio::test]
    async fn a_stop_refused_twice_reports_both_refusals() {
        let daemon = FakeStopDaemon::refusing(2);

        let err = stop_past_stale_process_records(&daemon, "vsc-workspace")
            .await
            .expect_err("a stop that never succeeds must surface as an error");

        assert_eq!(daemon.attempts(), 2, "the retry must be bounded to one");
        assert!(
            format!("{err}").contains("an earlier attempt failed with"),
            "the first refusal must survive as context, got: {err}"
        );
    }

    /// A stop the daemon accepts costs nothing extra — the retry is only for
    /// the refusal.
    #[tokio::test]
    async fn an_accepted_stop_is_made_once() {
        let daemon = FakeStopDaemon::refusing(0);

        stop_past_stale_process_records(&daemon, "vsc-workspace")
            .await
            .expect("an accepted stop must succeed");

        assert_eq!(
            daemon.attempts(),
            1,
            "a stop that worked must not be redone"
        );
    }

    // ---- issue #4 regression coverage: an undecodable containerList entry
    // must not read as "this workspace has no container" ----

    fn undecodable(id: &str, local_folder: &str) -> UndecodableSnapshot {
        UndecodableSnapshot {
            id: id.to_string(),
            labels: HashMap::from([(
                "devcontainer.local_folder".to_string(),
                local_folder.to_string(),
            )]),
            error: "missing field `status`".to_string(),
        }
    }

    /// An entry the models cannot read that carries *this* workspace's labels,
    /// with no readable container to fall back on, must fail the query.
    /// Silently dropping it makes `dev up` see an empty list and create a
    /// duplicate the daemon then rejects with an error that says nothing about
    /// the real cause.
    #[test]
    fn a_query_that_matches_only_an_undecodable_entry_fails_with_the_decode_cause() {
        let entries = vec![undecodable("vsc-mine", "/w/mine")];
        let filters = [("devcontainer.local_folder", "/w/mine")];

        let err = report_undecodable_match(&entries, &filters, 0)
            .expect_err("the workspace's own unreadable container must be reported");
        let message = format!("{err}");
        assert!(message.contains("vsc-mine"), "{message}");
        assert!(message.contains("missing field `status`"), "{message}");
    }

    /// The hard error exists only to stop `dev up` creating a duplicate it
    /// cannot see. Once the query *did* find a readable container for these
    /// labels, every command has what it came for — failing anyway would deny
    /// `dev status`/`exec`/`shell` a container they can reach and leave
    /// `dev down` unable to clean up.
    #[test]
    fn a_readable_match_keeps_the_query_working_despite_an_undecodable_sibling() {
        let entries = vec![undecodable("vsc-mine-stale", "/w/mine")];
        let filters = [("devcontainer.local_folder", "/w/mine")];

        assert!(
            report_undecodable_match(&entries, &filters, 1).is_ok(),
            "a reachable container must not be hidden by an unreadable sibling"
        );
    }

    /// The tolerance that made the fix work stays: another workspace's
    /// unreadable container must not break this workspace's discovery.
    #[test]
    fn an_unrelated_undecodable_entry_does_not_fail_the_query() {
        let entries = vec![undecodable("vsc-theirs", "/w/theirs")];
        assert!(
            report_undecodable_match(&entries, &[("devcontainer.local_folder", "/w/mine")], 0)
                .is_ok()
        );
        // Nor may an entry whose labels are unreadable too be blamed on a
        // workspace that never owned it.
        let bare = vec![UndecodableSnapshot {
            id: "<unknown>".to_string(),
            labels: HashMap::new(),
            error: "unreadable".to_string(),
        }];
        assert!(
            report_undecodable_match(&bare, &[("devcontainer.local_folder", "/w/mine")], 0).is_ok()
        );
    }

    /// An unfiltered listing asks about every container rather than a specific
    /// one, so it keeps reporting the containers it *can* read.
    #[test]
    fn an_unfiltered_listing_still_tolerates_undecodable_entries() {
        let entries = vec![undecodable("vsc-mine", "/w/mine")];
        assert!(report_undecodable_match(&entries, &[], 0).is_ok());
    }

    /// `remoteUser` is normally a name, and a name must not silently become
    /// root: `dev exec --user vscode` and every lifecycle hook would otherwise
    /// run as uid 0 on this runtime but as the named user on docker/podman.
    #[test]
    fn named_user_maps_to_raw_user_string() {
        match to_apple_user(Some("vscode")) {
            User::Raw { raw } => assert_eq!(raw.user_string, "vscode"),
            other => panic!("named user must map to User::Raw, got {other:?}"),
        }
        match to_apple_user(Some("node:node")) {
            User::Raw { raw } => assert_eq!(raw.user_string, "node:node"),
            other => panic!("named user:group must map to User::Raw, got {other:?}"),
        }
    }

    /// Numeric specs still take the id path, including the `uid:gid` form.
    #[test]
    fn numeric_user_maps_to_ids() {
        match to_apple_user(Some("1000")) {
            User::Id { id } => assert_eq!((id.uid, id.gid), (1000, 1000)),
            other => panic!("numeric user must map to User::Id, got {other:?}"),
        }
        match to_apple_user(Some("1000:2000")) {
            User::Id { id } => assert_eq!((id.uid, id.gid), (1000, 2000)),
            other => panic!("numeric uid:gid must map to User::Id, got {other:?}"),
        }
    }

    /// No user (and no meaningful user) means root, as before.
    #[test]
    fn missing_user_defaults_to_root_ids() {
        for spec in [None, Some(""), Some("   ")] {
            match to_apple_user(spec) {
                User::Id { id } => assert_eq!((id.uid, id.gid), (0, 0)),
                other => panic!("{spec:?} must default to uid/gid 0, got {other:?}"),
            }
        }
    }

    /// Only the start step can mean "the image has no such executable": by
    /// then the daemon has accepted the process configuration and is trying to
    /// execute it. A create failure, a wait failure and every XPC transport
    /// error are the runtime failing to run anything at all — and the readiness
    /// gate lets a missing command through, so misreading one of those as a
    /// missing shell would announce readiness for a container `dev exec` cannot
    /// use, which is the whole of issue #4.
    #[test]
    fn only_a_start_step_not_found_reads_as_a_missing_command() {
        let blamed = start_failure(
            "exec",
            "sh",
            "internalError: No such file or directory for sh",
        );
        assert!(is_missing_command_failure(&blamed), "{blamed}");

        // The same verdict on a step that never got as far as the executable.
        assert!(!is_missing_command_failure(&format!(
            "exec failed: {NO_SUCH_EXECUTABLE}"
        )));
        assert!(!is_missing_command_failure(&format!(
            "exec wait failed: {NO_SUCH_EXECUTABLE}"
        )));
        // A start that failed for a reason of the runtime's own.
        assert!(!is_missing_command_failure(
            "exec start failed: XPC send returned null"
        ));
        assert!(!is_missing_command_failure("exec start failed"));
        assert!(!is_missing_command_failure("no such file or directory"));
    }

    /// The `strerror` text alone attributes nothing: the start step chdirs into
    /// the working directory and mounts a rootfs under it, and each of those
    /// fails with the same `ENOENT` wording. Only the path the daemon named
    /// says whose fault it was — so a workspace folder that is not there, or a
    /// mount that did not attach, has to stay fatal to readiness.
    #[test]
    fn only_an_enoent_naming_the_executable_blames_the_image() {
        assert!(blames_the_executable(
            "sh",
            "internalError: exec /bin/sh: no such file or directory"
        ));
        assert!(blames_the_executable(
            "/bin/sh",
            "internalError: \"/bin/sh\": No such file or directory"
        ));
        assert!(blames_the_executable(
            "sh",
            "exec: \"sh\": executable file not found in $PATH"
        ));

        // The working directory this branch now sets on every exec.
        assert!(!blames_the_executable(
            "sh",
            "internalError: chdir /workspaces/api: no such file or directory"
        ));
        // A path that merely contains the executable's name is not it.
        assert!(!blames_the_executable(
            "sh",
            "internalError: chdir /usr/share/app: no such file or directory"
        ));
        // The guest's own failures, reported with the same words.
        assert!(!blames_the_executable(
            "sh",
            "internalError: mount /dev/vdb: no such file or directory"
        ));
        assert!(!blames_the_executable("sh", "internalError: invalidState"));
        assert!(!blames_the_executable(
            "",
            "internalError: no such file or directory"
        ));
    }

    /// End to end: a daemon that refuses the start naming the executable is
    /// tolerable to the readiness gate, and one that refuses it naming the
    /// working directory is not — even though both carry the same `ENOENT`
    /// wording.
    #[tokio::test]
    async fn an_enoent_about_the_working_directory_stays_fatal_to_readiness() {
        let blamed = FakeExecDaemon::refusing_the_start_with(
            "internalError: exec /bin/echo: no such file or directory",
        );
        let message = bounded_exec(&blamed)
            .await
            .expect_err("a refused start must surface as an error")
            .to_string();
        assert!(
            is_missing_command_failure(&message),
            "an ENOENT naming the executable is the image's business: {message}"
        );

        let elsewhere = FakeExecDaemon::refusing_the_start_with(
            "internalError: chdir /workspaces/api: no such file or directory",
        );
        let message = bounded_exec(&elsewhere)
            .await
            .expect_err("a refused start must surface as an error")
            .to_string();
        assert!(
            !is_missing_command_failure(&message),
            "an ENOENT this client cannot attribute to the command must stay fatal: {message}"
        );
    }

    /// The wording the classifier reads back is the wording the exec path
    /// actually produces, so the two cannot drift apart unnoticed.
    #[tokio::test]
    async fn a_failed_start_is_worded_the_way_the_classifier_reads_it() {
        let daemon = FakeExecDaemon::failing_start();
        let err = bounded_exec(&daemon)
            .await
            .expect_err("a failed start must surface as an error");

        let message = err.to_string();
        assert!(
            message.contains(&format!("exec {START_FAILED}: ")),
            "the classifier keys off this wording, got: {message}"
        );
        assert!(
            !is_missing_command_failure(&message),
            "a start refused for the runtime's own reason must stay fatal: {message}"
        );
    }

    /// The daemon keys processes by identifier within a container, and `dev up`
    /// execs lifecycle hooks concurrently — so two execs from one CLI run must
    /// never share an identifier.
    #[test]
    fn exec_process_ids_are_unique_per_call() {
        let ids: Vec<String> = (0..64).map(|_| next_process_id("exec")).collect();
        let unique: std::collections::HashSet<&String> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len(), "exec process ids must be unique");
        assert!(ids.iter().all(|id| id.starts_with("exec-")));
    }

    /// The command's first word is the executable and the rest are arguments;
    /// an empty command must not panic.
    #[test]
    fn exec_process_config_splits_command() {
        let config = exec_process_config(
            &["sh".to_string(), "-c".to_string(), "echo hi".to_string()],
            None,
            false,
            &defaults_in("/workspaces/demo"),
            None,
            &[],
        );
        assert_eq!(config.executable, "sh");
        assert_eq!(config.arguments, vec!["-c", "echo hi"]);
        assert!(!config.terminal);
        assert_eq!(config.working_directory, "/workspaces/demo");

        let empty = exec_process_config(&[], None, true, &defaults_in("/"), None, &[]);
        assert_eq!(empty.executable, "");
        assert!(empty.arguments.is_empty());
        assert!(empty.terminal);
    }

    fn defaults_in(working_directory: &str) -> ProcessDefaults {
        ProcessDefaults {
            working_directory: working_directory.to_string(),
            environment: Vec::new(),
        }
    }

    /// Apple's daemon gives an exec nothing the container has: with an empty
    /// environ there is no `PATH`, so `postCreateCommand: "npm install"` fails
    /// with command-not-found where docker — which inherits the container's
    /// environment — succeeds. Whatever the image and the devcontainer features
    /// put on `PATH` has to reach every exec.
    #[test]
    fn an_exec_inherits_the_containers_environment() {
        let defaults = ProcessDefaults {
            working_directory: "/workspaces/demo".to_string(),
            environment: vec![
                "PATH=/usr/local/share/nvm/versions/node/v22/bin:/usr/bin".to_string(),
                "NODE_VERSION=22".to_string(),
            ],
        };

        let config = exec_process_config(&["npm".to_string()], None, false, &defaults, None, &[]);

        assert_eq!(
            config.environment, defaults.environment,
            "an exec must run with the container's own environment"
        );
    }

    /// Per-exec env is layered on top of the container's own, and a name given
    /// twice has to end up with only the injected value: the daemon takes this
    /// array as the whole environment and does no merging of its own.
    #[test]
    fn per_exec_env_is_layered_over_the_containers_environment() {
        let defaults = ProcessDefaults {
            working_directory: "/workspaces/demo".to_string(),
            environment: vec![
                "PATH=/usr/local/bin:/usr/bin".to_string(),
                "NODE_VERSION=22".to_string(),
            ],
        };

        let config = exec_process_config(
            &["npm".to_string()],
            None,
            false,
            &defaults,
            None,
            &["TOKEN=t".to_string()],
        );

        assert_eq!(
            config.environment,
            vec![
                "PATH=/usr/local/bin:/usr/bin".to_string(),
                "NODE_VERSION=22".to_string(),
                "TOKEN=t".to_string(),
            ]
        );

        let shadowed = exec_process_config(
            &["npm".to_string()],
            None,
            false,
            &defaults,
            None,
            &["NODE_VERSION=23".to_string()],
        );

        assert_eq!(
            shadowed.environment,
            vec![
                "PATH=/usr/local/bin:/usr/bin".to_string(),
                "NODE_VERSION=23".to_string(),
            ],
            "an injected name must be the only entry under that name"
        );
    }

    /// The environment a container is created with is what its execs inherit,
    /// so the image's env and the config's env must both survive into it.
    #[test]
    fn the_created_containers_environment_is_what_execs_inherit() {
        let mut container_config = minimal_container_config();
        container_config
            .env
            .insert("DEV_MODE".to_string(), "1".to_string());

        let apple_config = to_apple_config(
            &container_config,
            ImageDescription::default(),
            &CachedImageConfig {
                env: vec!["PATH=/usr/local/bin:/usr/bin".to_string()],
                ..CachedImageConfig::default()
            },
        );

        let defaults = ProcessDefaults {
            working_directory: apple_config.init_process.working_directory.clone(),
            environment: apple_config.init_process.environment.clone(),
        };
        let exec = exec_process_config(&["sh".to_string()], None, false, &defaults, None, &[]);

        assert!(
            exec.environment
                .contains(&"PATH=/usr/local/bin:/usr/bin".to_string()),
            "the image's PATH must reach an exec, got: {:?}",
            exec.environment
        );
        assert!(exec.environment.contains(&"DEV_MODE=1".to_string()));
    }

    /// An exec must start in the container's own working directory, the way
    /// `docker exec` inherits the container's `WorkingDir`. Running everything
    /// from `/` breaks relative-path lifecycle hooks such as
    /// `postCreateCommand: npm install`.
    #[test]
    fn exec_working_directory_is_not_forced_to_root() {
        let config = exec_process_config(
            &["npm".to_string(), "install".to_string()],
            None,
            false,
            &defaults_in("/workspaces/project"),
            None,
            &[],
        );
        assert_eq!(
            config.working_directory, "/workspaces/project",
            "exec must run in the container's working directory"
        );
    }

    /// The daemon chdirs into whatever string it is handed, so an unusable
    /// value has to become `/` rather than fail the process.
    #[test]
    fn unusable_working_directories_fall_back_to_root() {
        for spec in ["", "relative/path"] {
            let config = exec_process_config(
                &["sh".to_string()],
                None,
                false,
                &defaults_in(spec),
                None,
                &[],
            );
            assert_eq!(
                config.working_directory, "/",
                "{spec:?} must fall back to /"
            );
        }
    }

    /// The resolved `workspaceFolder` is where a devcontainer's commands
    /// belong, so it wins over both the mount root and the image's
    /// `WorkingDir`; each of those is in turn the fallback for a container that
    /// has no folder, and no workspace at all.
    #[test]
    fn container_working_directory_prefers_the_workspace_folder() {
        let mount = WorkspaceMount {
            source: std::path::PathBuf::from("/host/monorepo"),
            target: "/srv/app".to_string(),
        };

        assert_eq!(
            container_working_directory(
                Some("/srv/app/packages/api"),
                Some(&mount),
                Some("/usr/src/app")
            ),
            "/srv/app/packages/api",
            "a workspaceFolder subdirectory must win over the mount root"
        );
        assert_eq!(
            container_working_directory(None, Some(&mount), Some("/usr/src/app")),
            "/srv/app"
        );
        assert_eq!(
            container_working_directory(None, None, Some("/usr/src/app")),
            "/usr/src/app"
        );
        assert_eq!(container_working_directory(None, None, None), "/");
        assert_eq!(container_working_directory(Some(""), None, Some("")), "/");
        assert_eq!(
            container_working_directory(Some("packages/api"), None, None),
            "/"
        );
    }

    /// The container config `dev up` produces for a monorepo must start its
    /// processes in the configured project directory, which is what every exec
    /// then inherits.
    #[test]
    fn to_apple_config_runs_in_the_resolved_workspace_folder() {
        let mut container_config = minimal_container_config();
        container_config.workspace_mount = Some(WorkspaceMount {
            source: std::path::PathBuf::from("/host/monorepo"),
            target: "/srv/app".to_string(),
        });
        container_config.workspace_folder = Some("/srv/app/packages/api".to_string());

        let apple_config = to_apple_config(
            &container_config,
            ImageDescription::default(),
            &CachedImageConfig {
                working_dir: Some("/usr/src/app".to_string()),
                ..CachedImageConfig::default()
            },
        );

        assert_eq!(
            apple_config.init_process.working_directory,
            "/srv/app/packages/api"
        );
        assert_eq!(
            apple_config.mounts.last().map(|m| m.destination.as_str()),
            Some("/srv/app"),
            "the source tree is still mounted at the mount target"
        );
    }

    fn minimal_container_config() -> ContainerConfig {
        ContainerConfig {
            image: "docker.io/library/alpine:latest".to_string(),
            name: "vsc-test".to_string(),
            labels: HashMap::new(),
            env: HashMap::new(),
            mounts: vec![],
            volumes: vec![],
            tmpfs: vec![],
            ports: vec![],
            workspace_mount: None,
            workspace_folder: None,
            extra_args: vec![],
            entrypoint: None,
            init: false,
            privileged: false,
            cap_add: vec![],
            security_opt: vec![],
            userns_mode: None,
            memory: None,
            memory_swap: None,
            cpus: None,
            extra_hosts: vec![],
        }
    }

    /// A name at or under the limit must pass through untouched.
    #[test]
    fn short_container_id_is_not_truncated() {
        let short = "vsc-tiny-project";
        assert_eq!(truncate_container_id(short), short);

        let exact = "a".repeat(MAX_CONTAINER_ID_LEN);
        assert_eq!(truncate_container_id(&exact), exact);
    }

    /// Truncation must land exactly on the limit — one byte over and the daemon
    /// rejects the create with EINVAL.
    #[test]
    fn truncated_container_id_has_exact_max_length() {
        let name = format!("vsc-my-project-{}", "a".repeat(64));
        let id = truncate_container_id(&name);
        assert_eq!(id.len(), MAX_CONTAINER_ID_LEN);
    }

    /// A locally built image has no registry to ask, so its environment and
    /// working directory can only come from the config blob on disk. Losing
    /// them silently drops whatever the devcontainer features put on `PATH`.
    #[test]
    fn image_config_is_read_from_an_oci_config_document() {
        let document = serde_json::json!({
            "config": {
                "Env": ["PATH=/usr/local/bin:/usr/bin", "NODE_VERSION=22"],
                "User": "node",
                "WorkingDir": "/workspaces"
            }
        });

        let config = CachedImageConfig::from_oci_config(&document);
        assert_eq!(
            config.env,
            vec![
                "PATH=/usr/local/bin:/usr/bin".to_string(),
                "NODE_VERSION=22".to_string()
            ]
        );
        assert_eq!(config.user.as_deref(), Some("node"));
        assert_eq!(config.working_dir.as_deref(), Some("/workspaces"));
    }

    #[test]
    fn an_image_config_without_a_config_section_yields_defaults() {
        let config = CachedImageConfig::from_oci_config(&serde_json::json!({}));
        assert!(config.env.is_empty());
        assert_eq!(config.user, None);
        assert_eq!(config.working_dir, None);
    }

    /// Two workspaces whose names share a long prefix must not collide. The retained
    /// suffix is what supplies the entropy, so a prefix-only truncation would be wrong.
    #[test]
    fn truncation_preserves_distinguishing_suffix() {
        let a = format!("vsc-my-project-with-a-long-name-{}", "1".repeat(64));
        let b = format!("vsc-my-project-with-a-long-name-{}", "2".repeat(64));

        let (id_a, id_b) = (truncate_container_id(&a), truncate_container_id(&b));

        assert_ne!(
            id_a, id_b,
            "names differing only in suffix must not collide"
        );
        assert!(id_a.ends_with(&a[a.len() - 18..]));
    }

    /// The Apple container config built from a `dev up`-style `ContainerConfig`
    /// must (a) truncate the ID to Apple's limit and (b) carry the
    /// `devcontainer.local_folder` label that `dev status`/`dev exec` filter on.
    ///
    /// This characterizes the creation→discovery contract at the heart of issue
    /// #4 — `dev up` reported readiness for a container `dev status`/`dev exec`
    /// could not find. It does not reproduce the original break (which was a
    /// `containerList` decode failure, covered in
    /// `apple_container::models::tests`); it pins the two invariants any future
    /// change to `to_apple_config` must preserve: the ID stays inside the
    /// daemon's length limit, and the labels `workspace_labels(workspace, None)`
    /// queries with are actually set on the created container.
    #[test]
    fn to_apple_config_truncates_id_and_carries_discovery_label() {
        use crate::runtime::WorkspaceMount;
        use crate::util::{container_name, workspace_labels};

        let workspace = std::path::Path::new("/tmp/test-apple-repro");
        let config_file = workspace.join(".devcontainer/devcontainer.json");

        // Build the ContainerConfig exactly as `commands::up::run` does: the
        // name comes from `container_name(workspace)` and the labels from
        // `workspace_labels(workspace, Some(config_file))`.
        let name = container_name(workspace);
        let labels: HashMap<String, String> = workspace_labels(workspace, Some(&config_file))
            .into_iter()
            .collect();
        let local_folder = labels
            .get("devcontainer.local_folder")
            .expect("up config must set devcontainer.local_folder")
            .clone();

        let container_config = ContainerConfig {
            image: "docker.io/library/alpine:latest".to_string(),
            name: name.clone(),
            labels,
            env: HashMap::new(),
            mounts: vec![],
            volumes: vec![],
            tmpfs: vec![],
            ports: vec![],
            workspace_mount: Some(WorkspaceMount {
                source: workspace.to_path_buf(),
                target: "/workspaces/test-apple-repro".to_string(),
            }),
            workspace_folder: Some("/workspaces/test-apple-repro".to_string()),
            extra_args: vec![],
            entrypoint: None,
            init: false,
            privileged: false,
            cap_add: vec![],
            security_opt: vec![],
            userns_mode: None,
            memory: None,
            memory_swap: None,
            cpus: None,
            extra_hosts: vec![],
        };

        let image = ImageDescription::default();
        let image_config = CachedImageConfig {
            working_dir: Some("/usr/src/app".to_string()),
            ..CachedImageConfig::default()
        };
        let apple_config = to_apple_config(&container_config, image, &image_config);

        // (a) ID fits Apple's daemon limit.
        assert_eq!(
            apple_config.id.len(),
            MAX_CONTAINER_ID_LEN,
            "Apple container ID must be truncated to the daemon limit"
        );
        assert_ne!(apple_config.id, container_config.name);

        // (b) The discovery label survives into the Apple config, and the label
        // that `dev status`/`dev exec` query with (`workspace_labels(workspace, None)`,
        // which is local_folder only) matches it — so a container created by
        // `dev up` is findable by the same workspace label.
        assert_eq!(
            apple_config.labels.get("devcontainer.local_folder"),
            Some(&local_folder),
            "created container must carry the workspace local_folder label"
        );
        let discovery_labels = workspace_labels(workspace, None);
        for (key, value) in &discovery_labels {
            assert_eq!(
                apple_config.labels.get(key),
                Some(value),
                "discovery label {key} must match the label set at create time"
            );
        }

        // (c) The container runs in the workspace folder, which is what execs
        // inherit — lifecycle hooks would otherwise run in `/`.
        assert_eq!(
            apple_config.init_process.working_directory, "/workspaces/test-apple-repro",
            "container working directory must be the workspace folder"
        );
    }

    /// Direct integration test: create + start a container using AppleRuntime,
    /// mirroring the minimal test from apple-test.
    ///
    /// Ignored by default: requires a running Apple Container daemon and pulls an
    /// image over the network. Run with `cargo test --features apple -- --ignored`.
    #[tokio::test]
    #[ignore = "requires a live Apple Container daemon and network access"]
    #[cfg(target_os = "macos")]
    async fn test_apple_runtime_lifecycle() {
        let runtime = AppleRuntime::connect().expect("connect failed");
        let container_id = "apple-runtime-test-lifecycle";
        let image_ref = "mcr.microsoft.com/devcontainers/base:ubuntu";

        // Pull and unpack image
        let platform = serde_json::json!({"architecture": "arm64", "os": "linux"});
        let platform_json = serde_json::to_vec(&platform).unwrap();
        let image_desc_bytes = apple_container::build::pull_image(image_ref, &platform_json)
            .await
            .expect("pull_image failed");
        apple_container::build::unpack_image(&image_desc_bytes, &platform_json)
            .await
            .expect("unpack_image failed");
        let image: ImageDescription =
            serde_json::from_slice(&image_desc_bytes).expect("parse image descriptor failed");

        // Get default kernel
        let kernel = runtime
            .client
            .get_default_kernel()
            .await
            .expect("get_default_kernel failed");

        // Build config matching the minimal test
        let config = ContainerConfiguration {
            id: container_id.to_string(),
            image,
            mounts: vec![],
            published_ports: vec![],
            labels: HashMap::new(),
            init_process: ProcessConfiguration {
                executable: "sleep".to_string(),
                arguments: vec!["3600".to_string()],
                environment: vec![
                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
                ],
                working_directory: "/".to_string(),
                terminal: false,
                user: User::Raw {
                    raw: UserString {
                        user_string: "root".to_string(),
                    },
                },
                supplemental_groups: vec![],
                rlimits: vec![],
            },
            resources: Resources {
                cpus: 4,
                memory_in_bytes: 1024 * 1024 * 1024,
            },
            runtime_handler: "container-runtime-linux".to_string(),
            platform: Platform {
                architecture: "arm64".to_string(),
                os: "linux".to_string(),
            },
            networks: vec![NetworkInfo {
                network: "default".to_string(),
                options: NetworkOptions {
                    hostname: Some(container_id.to_string()),
                    mtu: Some(1280),
                },
            }],
            dns: Some(DnsInfo {
                nameservers: vec![],
                search_domains: vec![],
                options: vec![],
            }),
        };

        // Clean up any previous test container
        let _ = runtime.client.stop(container_id).await;
        let _ = runtime.client.delete(container_id, true).await;

        // Create
        runtime
            .client
            .create(&config, &kernel)
            .await
            .expect("create failed");

        // Start (bootstrap + start_process)
        let devnull = std::fs::File::open("/dev/null").expect("open /dev/null");
        let fd = devnull.as_raw_fd();
        runtime
            .client
            .bootstrap(container_id, fd, fd, fd)
            .await
            .expect("bootstrap failed");
        runtime
            .client
            .start_process(container_id, container_id)
            .await
            .expect("start_process failed");

        // Verify running
        let snapshot = runtime.client.get(container_id).await.expect("get failed");
        assert_eq!(
            snapshot.status,
            RuntimeStatus::Running,
            "container should be running"
        );

        // Clean up
        runtime
            .client
            .stop(container_id)
            .await
            .expect("stop failed");
        runtime
            .client
            .delete(container_id, true)
            .await
            .expect("delete failed");
    }

    /// Integration test using the public runtime API (create_container / start_container)
    /// with a realistic ContainerConfig matching what `dev up` produces.
    ///
    /// Ignored by default: requires a running Apple Container daemon and pulls an
    /// image over the network. Run with `cargo test --features apple -- --ignored`.
    #[tokio::test]
    #[ignore = "requires a live Apple Container daemon and network access"]
    #[cfg(target_os = "macos")]
    async fn test_apple_runtime_api_lifecycle() {
        let runtime = AppleRuntime::connect().expect("connect failed");
        // Use a long ID (>36 chars) to verify truncation works
        let container_id = "vsc-test-apple-workspace-d3a8ce6bf5e568384dcfdf4b671042dd9e069a6645ad70d422ff0f4f8f793b62";
        let truncated_id = format!(
            "{}-{}",
            &container_id[..17],
            &container_id[container_id.len() - 18..]
        );
        let image_ref = "mcr.microsoft.com/devcontainers/base:ubuntu";

        // Pull and unpack image (same as dev up)
        let platform = serde_json::json!({"architecture": "arm64", "os": "linux"});
        let platform_json = serde_json::to_vec(&platform).unwrap();
        let image_desc_bytes = apple_container::build::pull_image(image_ref, &platform_json)
            .await
            .expect("pull_image failed");
        apple_container::build::unpack_image(&image_desc_bytes, &platform_json)
            .await
            .expect("unpack_image failed");

        // Create a temp workspace directory following the project's test conventions
        let temp_dir = TempDir::new().unwrap();
        let workspace_path = temp_dir.path().to_path_buf();
        let devcontainer_dir = workspace_path.join(".devcontainer");
        std::fs::create_dir_all(&devcontainer_dir).unwrap();
        std::fs::write(
            devcontainer_dir.join("devcontainer.json"),
            r#"{"name":"Test","image":"mcr.microsoft.com/devcontainers/base:ubuntu"}"#,
        )
        .unwrap();

        // Build a ContainerConfig matching what dev up would create
        let container_config = ContainerConfig {
            image: image_ref.to_string(),
            name: container_id.to_string(),
            labels: {
                let mut labels = HashMap::new();
                labels.insert(
                    "devcontainer.local_folder".to_string(),
                    workspace_path.to_string_lossy().to_string(),
                );
                labels.insert(
                    "devcontainer.config_file".to_string(),
                    devcontainer_dir
                        .join("devcontainer.json")
                        .to_string_lossy()
                        .to_string(),
                );
                labels
            },
            env: {
                let mut env = HashMap::new();
                env.insert("REMOTE_CONTAINERS".to_string(), "true".to_string());
                env
            },
            mounts: vec![],
            volumes: vec![],
            tmpfs: vec![],
            ports: vec![],
            workspace_mount: Some(crate::runtime::WorkspaceMount {
                source: workspace_path.clone(),
                target: "/workspaces/test-apple-workspace".to_string(),
            }),
            workspace_folder: Some("/workspaces/test-apple-workspace".to_string()),
            extra_args: vec![],
            entrypoint: None,
            init: false,
            privileged: false,
            cap_add: vec![],
            security_opt: vec![],
            userns_mode: None,
            memory: None,
            memory_swap: None,
            cpus: None,
            extra_hosts: vec![],
        };

        // Clean up any previous test container (using truncated ID)
        let _ = runtime.client.stop(&truncated_id).await;
        let _ = runtime.client.delete(&truncated_id, true).await;

        // Use the public API (same as dev up)
        let id = runtime
            .create_container(&container_config)
            .await
            .expect("create_container failed");
        assert_eq!(
            id, truncated_id,
            "create_container should return truncated ID"
        );
        runtime
            .start_container(&id)
            .await
            .expect("start_container failed");

        // Verify running
        let snapshot = runtime.client.get(&id).await.expect("get failed");
        assert_eq!(
            snapshot.status,
            RuntimeStatus::Running,
            "container should be running"
        );

        // Clean up
        runtime
            .client
            .stop(&truncated_id)
            .await
            .expect("stop failed");
        runtime
            .client
            .delete(&truncated_id, true)
            .await
            .expect("delete failed");
    }

    /// Integration test for the `dev exec` path. Covers the three ways exec was
    /// broken on the issue #4 path: the process was never started (so `exec`
    /// hung forever), the exit code was hardcoded to 0 (so every failure looked
    /// like success), and stdin was never closed (so any command that reads it
    /// hung forever).
    ///
    /// Ignored by default: requires a running Apple Container daemon and pulls
    /// an image over the network. Run with
    /// `cargo test --features apple -- --ignored`.
    #[tokio::test]
    #[ignore = "requires a live Apple Container daemon and network access"]
    #[cfg(target_os = "macos")]
    async fn test_apple_runtime_exec_runs_and_returns() {
        let runtime = AppleRuntime::connect().expect("connect failed");
        let container_id = "apple-runtime-exec-test";
        let image_ref = "docker.io/library/alpine:latest";

        // Pull and unpack image.
        let platform = serde_json::json!({"architecture": "arm64", "os": "linux"});
        let platform_json = serde_json::to_vec(&platform).unwrap();
        let image_desc_bytes = apple_container::build::pull_image(image_ref, &platform_json)
            .await
            .expect("pull_image failed");
        apple_container::build::unpack_image(&image_desc_bytes, &platform_json)
            .await
            .expect("unpack_image failed");
        let image: ImageDescription =
            serde_json::from_slice(&image_desc_bytes).expect("parse image descriptor failed");
        let kernel = runtime
            .client
            .get_default_kernel()
            .await
            .expect("get_default_kernel failed");

        let config = ContainerConfiguration {
            id: container_id.to_string(),
            image,
            mounts: vec![],
            published_ports: vec![],
            labels: HashMap::new(),
            init_process: ProcessConfiguration {
                executable: "sleep".to_string(),
                arguments: vec!["3600".to_string()],
                environment: vec![],
                working_directory: "/tmp".to_string(),
                terminal: false,
                user: User::Raw {
                    raw: UserString {
                        user_string: "root".to_string(),
                    },
                },
                supplemental_groups: vec![],
                rlimits: vec![],
            },
            resources: Resources {
                cpus: 4,
                memory_in_bytes: 1024 * 1024 * 1024,
            },
            runtime_handler: "container-runtime-linux".to_string(),
            platform: Platform {
                architecture: "arm64".to_string(),
                os: "linux".to_string(),
            },
            networks: vec![NetworkInfo {
                network: "default".to_string(),
                options: NetworkOptions {
                    hostname: Some(container_id.to_string()),
                    mtu: Some(1280),
                },
            }],
            dns: Some(DnsInfo {
                nameservers: vec![],
                search_domains: vec![],
                options: vec![],
            }),
        };

        // Clean up any previous test container.
        let _ = runtime.client.stop(container_id).await;
        let _ = runtime.client.delete(container_id, true).await;

        runtime
            .client
            .create(&config, &kernel)
            .await
            .expect("create failed");
        let devnull = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .expect("open /dev/null");
        let fd = devnull.as_raw_fd();
        runtime
            .client
            .bootstrap(container_id, fd, fd, fd)
            .await
            .expect("bootstrap failed");
        runtime
            .client
            .start_process(container_id, container_id)
            .await
            .expect("start_process failed");

        // Each exec is wrapped in a timeout so a regression that reintroduces a
        // hang fails fast instead of stalling CI.
        async fn bounded(runtime: &AppleRuntime, id: &str, cmd: &[&str]) -> ExecResult {
            let cmd: Vec<String> = cmd.iter().map(|s| s.to_string()).collect();
            let described = cmd.join(" ");
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                runtime.exec(id, &cmd, None, None, &[]),
            )
            .await
            .unwrap_or_else(|_| panic!("exec hung: {described}"))
            .unwrap_or_else(|e| panic!("exec failed: {described}: {e}"))
        }

        let result = bounded(&runtime, container_id, &["echo", "hello"]).await;
        assert_eq!(
            result.stdout.trim(),
            "hello",
            "exec should return command output"
        );
        assert_eq!(result.exit_code, 0, "a successful command must report 0");

        // A failing command must report its real status, or lifecycle hook
        // failures and `dev exec` exit codes are silently swallowed.
        let failed = bounded(
            &runtime,
            container_id,
            &["sh", "-c", "echo oops >&2; exit 7"],
        )
        .await;
        assert_eq!(failed.exit_code, 7, "exit code must be propagated");
        assert_eq!(failed.stderr.trim(), "oops");

        // An exec starts in the container's working directory, not `/`, so
        // relative-path lifecycle hooks resolve the way they do on docker.
        let cwd = bounded(&runtime, container_id, &["pwd"]).await;
        assert_eq!(
            cwd.stdout.trim(),
            "/tmp",
            "exec must inherit the container's working directory"
        );

        // Nothing writes to the exec'd process's stdin, so it must see EOF.
        // `cat` would otherwise block until the container is killed.
        let piped = bounded(&runtime, container_id, &["cat"]).await;
        assert_eq!(piped.exit_code, 0, "cat must exit once stdin reaches EOF");
        assert!(piped.stdout.is_empty());

        // The piped exec keeps stderr off stdout, and a stdin that never ends
        // does not hold the call open once the process has exited.
        {
            use crate::runtime::fake_daemon::run_captured_piped;
            let run = |script: &'static str,
                       stdin: Box<dyn tokio::io::AsyncRead + Send + Unpin>| {
                let runtime = &runtime;
                async move {
                    let cmd = vec!["sh".to_string(), "-c".to_string(), script.to_string()];
                    let (code, out, err) = run_captured_piped(
                        std::time::Duration::from_secs(10),
                        Some(stdin),
                        |stdio| runtime.exec_piped(container_id, &cmd, None, None, &[], stdio),
                    )
                    .await;
                    (code.expect("piped exec failed"), out, err)
                }
            };
            let (code, out, err) = run("cat; echo err >&2; exit 3", Box::new(&b"hi"[..])).await;
            assert_eq!((code, out, err), (3, b"hi".to_vec(), b"err\n".to_vec()));
            let (never_ends, _held_open) = tokio::io::duplex(64);
            let (code, out, _) = run("echo done", Box::new(never_ends)).await;
            assert_eq!((code, out), (0, b"done\n".to_vec()));
            let cmd = vec!["sh".to_string(), "-c".to_string(), "pwd".to_string()];
            let (code, out, _) =
                run_captured_piped(std::time::Duration::from_secs(10), None, |stdio| {
                    runtime.exec_piped(container_id, &cmd, None, Some("/usr"), &[], stdio)
                })
                .await;
            assert_eq!(
                (code.expect("piped exec failed"), out),
                (0, b"/usr\n".to_vec())
            );
            let env = runtime
                .container_env(container_id)
                .await
                .expect("container_env failed");
            assert!(env.iter().any(|entry| entry.starts_with("PATH=")));
        }

        // Live smoke for Apple's terminal exec contract: `terminal=true`
        // starts with stdin/stdout and no separate stderr fd, then reports its
        // exit — and the guest's stderr still reaches the caller, because the
        // daemon relays it over the pty. That last part is the premise the
        // whole fix rests on: if it did not hold, `dev shell` would silently
        // lose every error message the shell printed. So the process writes to
        // stderr and the fd handed over as stdout is a pipe this reads back,
        // rather than /dev/null with nobody looking.
        let defaults = ProcessDefaults {
            working_directory: "/tmp".to_string(),
            environment: Vec::new(),
        };
        let proc_config = exec_process_config(
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "echo oops >&2; exit 0".to_string(),
            ],
            None,
            true,
            &defaults,
            None,
            &[],
        );
        let (terminal_out, terminal_in) = terminal_pipe();
        let process_id = next_process_id("exec-interactive-smoke");
        runtime
            .client
            .create_process(
                container_id,
                &process_id,
                &proc_config,
                fd,
                terminal_in.as_raw_fd(),
                None,
            )
            .await
            .expect("terminal create_process failed");
        // The daemon has its own copy; this one would otherwise hold the pipe
        // open against the read below.
        drop(terminal_in);

        let (issued, on_the_wire) = tokio::sync::oneshot::channel();
        let exit_wait = runtime
            .client
            .wait_process_issuing(container_id, &process_id, issued);
        tokio::pin!(exit_wait);
        start_with_registered_exit_wait(
            "exec_interactive",
            &proc_config.executable,
            &mut exit_wait,
            on_the_wire,
            runtime.client.start_process(container_id, &process_id),
        )
        .await
        .expect("terminal start_process failed");

        let exit_code = tokio::time::timeout(std::time::Duration::from_secs(30), exit_wait)
            .await
            .expect("terminal exec wait hung")
            .expect("terminal exec wait failed");
        assert_eq!(exit_code, 0);

        let relayed = read_until(&terminal_out, "oops", std::time::Duration::from_secs(10));
        assert!(
            relayed.contains("oops"),
            "a terminal exec omits the stderr fd, so the guest's stderr must arrive on the \
             terminal instead; got {relayed:?}"
        );

        // Clean up. The daemon can report a stop timeout after the container
        // has stopped, so deletion is the authoritative cleanup check.
        let _ = stop_past_stale_process_records(&runtime.client, container_id).await;
        for _ in 0..20 {
            if runtime
                .client
                .get(container_id)
                .await
                .map(|snapshot| snapshot.status != RuntimeStatus::Running)
                .unwrap_or(true)
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        runtime
            .client
            .delete(container_id, true)
            .await
            .expect("delete failed");
    }

    // ---- Apple interactive-shell regression: stderr omitted when terminal=true

    /// The caller-side half of the terminal stderr contract: `dev shell`'s
    /// process configuration must ask for a terminal, which is what makes the
    /// client omit the stderr fd. That omission is proved against the XPC
    /// message itself in `apple_container`'s own
    /// `a_terminal_process_request_carries_no_stderr_key`, which is the only
    /// place the key's presence is observable; asserting it against a stand-in
    /// here would only restate the `None` this file passes in.
    #[test]
    fn the_interactive_exec_configuration_asks_for_a_terminal() {
        let defaults = ProcessDefaults {
            working_directory: "/tmp".to_string(),
            environment: Vec::new(),
        };

        let interactive =
            exec_process_config(&["/bin/sh".to_string()], None, true, &defaults, None, &[]);
        assert!(
            interactive.terminal,
            "dev shell runs against the caller's terminal"
        );

        let captured =
            exec_process_config(&["/bin/sh".to_string()], None, false, &defaults, None, &[]);
        assert!(
            !captured.terminal,
            "a captured exec reads its own stdout and stderr and must not ask for a pty"
        );
    }

    /// The peer's copy-in exec configuration must not ask for a terminal (the
    /// daemon would then reject the stderr fd) and must not interpolate the
    /// target into the shell text.
    #[test]
    fn the_copy_in_exec_is_not_a_terminal_and_carries_stderr() {
        let defaults = ProcessDefaults {
            working_directory: "/tmp".to_string(),
            environment: Vec::new(),
        };

        let config = exec_process_config(
            &paste_bridge::receive_file_command("/tmp/dev-paste/x"),
            Some("vscode"),
            false,
            &defaults,
            None,
            &[],
        );

        assert!(
            !config.terminal,
            "a copy-in exec must not ask for a terminal or the daemon rejects its stderr fd"
        );
        assert_eq!(
            config.executable, "sh",
            "the copy-in exec must run through sh"
        );
        assert_eq!(
            config.arguments.last().map(String::as_str),
            Some("/tmp/dev-paste/x"),
            "the target must be passed verbatim as the last argument, not interpolated"
        );
    }

    /// Guard against an over-broad fix that drops stderr everywhere: noninteractive
    /// exec must still carry all three fds and return its captured output.
    #[tokio::test]
    async fn exec_noninteractive_retains_all_three_fds() {
        let daemon = FakeExecDaemon::producing("hello\n", "oops\n", 0);
        let result = bounded_exec(&daemon)
            .await
            .expect("exec must produce a result");

        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout, "hello\n");
        assert_eq!(result.stderr, "oops\n");
        assert!(
            daemon.created_stderr.load(Ordering::SeqCst),
            "noninteractive must retain stderr"
        );
    }
}
