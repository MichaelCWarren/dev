use bollard::Docker;
use bollard::exec::{CreateExecOptions, ResizeExecOptions, StartExecResults};
use bollard::models::{ContainerCreateBody, SystemInfo};
use bollard::query_parameters::{
    BuildImageOptions, BuilderVersion, CreateContainerOptions, CreateImageOptions,
    ListContainersOptions, RemoveContainerOptions, StartContainerOptions, StopContainerOptions,
};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::OnceLock;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::devcontainer::secrets::SecretValue;
use crate::error::DevError;
use crate::runtime::host_access::{DetectedDaemon, HostAccess};
use crate::runtime::paste_bridge;
use crate::runtime::piped::{forward_stdin, write_host_stdout};
use crate::runtime::terminal_relay::{
    HostTerminal, KeyHandling, RawModeGuard, SessionPeer, StdinReader, UnitFut, relay_terminal,
};
use crate::runtime::{
    AttachedExec, BoxFut, ContainerConfig, ContainerInfo, ContainerRuntime, ContainerState,
    ExecResult, ImageInfo, ImageMetadata, PipedStdio, PortMapping, UnrecordedRun, env_assignments,
};

/// The raw stream half of a started exec, as bollard hands it back.
type ExecOutput = std::pin::Pin<
    Box<
        dyn futures_util::Stream<
                Item = Result<bollard::container::LogOutput, bollard::errors::Error>,
            > + Send,
    >,
>;

/// The raw input half of a started exec, as bollard hands it back.
type ExecInput = std::pin::Pin<Box<dyn tokio::io::AsyncWrite + Send>>;

/// Route an exec's multiplexed output: stdout and raw console data to
/// `stdout`, stderr to `stderr`, and echoed stdin nowhere.
///
/// Each chunk is flushed as it is written. A failed stderr write is ignored so
/// a closed host stderr cannot end the session; a failed stdout write ends it.
async fn demux_exec_output<S, O, E>(
    mut output: S,
    stdout: &mut O,
    stderr: &mut E,
) -> Result<(), DevError>
where
    S: futures_util::Stream<Item = Result<bollard::container::LogOutput, bollard::errors::Error>>
        + Unpin,
    O: AsyncWrite + Unpin + ?Sized,
    E: AsyncWrite + Unpin + ?Sized,
{
    use bollard::container::LogOutput;
    use futures_util::StreamExt;

    while let Some(frame) = output.next().await {
        let frame = frame.map_err(|e| DevError::Io(std::io::Error::other(e)))?;
        match frame {
            LogOutput::StdOut { message } | LogOutput::Console { message } => {
                write_host_stdout(stdout, &message).await?;
            }
            LogOutput::StdErr { message } => {
                let _ = stderr.write_all(&message).await;
                let _ = stderr.flush().await;
            }
            LogOutput::StdIn { .. } => {}
        }
    }
    Ok(())
}

/// Adapts bollard's `LogOutput` stream into an `AsyncRead` byte stream.
struct LogOutputStream {
    inner: ExecOutput,
    buffer: bytes::BytesMut,
}

impl tokio::io::AsyncRead for LogOutputStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.buffer.is_empty() {
            let n = std::cmp::min(buf.remaining(), self.buffer.len());
            buf.put_slice(&self.buffer.split_to(n));
            return std::task::Poll::Ready(Ok(()));
        }

        match self.inner.as_mut().poll_next(cx) {
            std::task::Poll::Ready(Some(Ok(log_output))) => {
                let data = match log_output {
                    bollard::container::LogOutput::StdOut { message } => message,
                    bollard::container::LogOutput::StdErr { message } => message,
                    _ => return self.poll_read(cx, buf),
                };
                let n = std::cmp::min(buf.remaining(), data.len());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    self.buffer.extend_from_slice(&data[n..]);
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(Some(Err(e))) => {
                std::task::Poll::Ready(Err(std::io::Error::other(e)))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// Copy a container's log stream into the write half of a duplex pipe.
///
/// Runs as a spawned task; the reader half sees EOF when the stream ends or
/// the daemon drops it. Transport errors are reported on stderr, since the
/// caller only holds a byte stream.
async fn forward_log_stream(
    client: Docker,
    id: String,
    options: bollard::query_parameters::LogsOptions,
    mut writer: tokio::io::DuplexStream,
) {
    use futures_util::StreamExt;
    use tokio::io::AsyncWriteExt;

    let mut stream = client.logs(&id, Some(options));
    while let Some(item) = stream.next().await {
        let data = match item {
            Ok(bollard::container::LogOutput::StdOut { message })
            | Ok(bollard::container::LogOutput::StdErr { message }) => message,
            Ok(_) => continue,
            Err(e) => {
                eprintln!("Warning: log stream for container '{id}' ended with an error: {e}");
                break;
            }
        };
        if writer.write_all(&data).await.is_err() {
            break; // reader went away
        }
    }
}

/// Shared bollard-backed runtime used by both Docker and Podman.
pub struct BollardRuntime {
    client: Docker,
    socket: String,
    /// Filled once, at connect time, by `detect_host_access_impl`. Empty
    /// means detection has not run yet; `host_access()` and `daemon_version()`
    /// read it and never block waiting for it to fill.
    detected: OnceLock<DetectedDaemon>,
}

/// Which Docker distribution answered, or is named by the socket that
/// answered — the flavor is what decides everything in `HostAccess::for_flavor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockerFlavor {
    DockerDesktop,
    OrbStack,
    Colima,
    Engine,
}

impl DockerFlavor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DockerDesktop => "docker-desktop",
            Self::OrbStack => "orbstack",
            Self::Colima => "colima",
            Self::Engine => "engine",
        }
    }
}

impl std::fmt::Display for DockerFlavor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tell one Docker flavor from another using whatever is available: the
/// daemon's own description of itself, and otherwise the socket path that
/// reached it. Both are passed in rather than read, so this is testable
/// without a daemon.
pub fn detect_flavor(info: Option<&SystemInfo>, socket_path: &str) -> Option<DockerFlavor> {
    info.and_then(detect_flavor_from_info)
        .or_else(|| detect_flavor_from_socket_path(socket_path))
}

/// What the daemon said about itself, when that is enough to name a flavor.
/// `Engine` is the catch-all and its table row asserts same-kernel
/// semantics: `:host-gateway` reaches the host, bind mounts keep their
/// ownership. Nothing runs a Docker daemon on the Darwin kernel, so on macOS
/// a daemon that named nothing recognizable is inside some VM (Rancher
/// Desktop, Docker Machine, minikube, a forwarded socket) and calling it
/// `Engine` would hand a container an alias resolving to the VM rather than
/// the Mac. There, "nothing I recognize" is not a conclusion.
fn detect_flavor_from_info(info: &SystemInfo) -> Option<DockerFlavor> {
    let os = info.operating_system.as_deref().unwrap_or_default();
    if contains_ascii_case_insensitive(os, "Docker Desktop") {
        Some(DockerFlavor::DockerDesktop)
    } else if contains_ascii_case_insensitive(os, "OrbStack") {
        Some(DockerFlavor::OrbStack)
    } else if is_colima_guest_name(info.name.as_deref()) {
        Some(DockerFlavor::Colima)
    } else if cfg!(target_os = "macos") {
        None
    } else {
        Some(DockerFlavor::Engine)
    }
}

/// Colima names the Lima guest after the profile, so `operating_system` (the
/// guest distro) cannot discriminate it — only `name` can.
fn is_colima_guest_name(name: Option<&str>) -> bool {
    matches!(name, Some(name) if name == "colima" || name.starts_with("colima-"))
}

fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

/// The daemon did not answer in time, so only the socket path is left, and it
/// decides only when it is flavor-specific. `/var/run/docker.sock` and
/// friends are any flavor at all, and guessing `Engine` there would put
/// `--add-host host.docker.internal:host-gateway` on a symlinked Docker
/// Desktop.
fn detect_flavor_from_socket_path(socket_path: &str) -> Option<DockerFlavor> {
    let path = Path::new(socket_path);
    // `.orbstack` and `.colima` are tested first because OrbStack also
    // populates `~/.docker/run/docker.sock`, and matching that one first
    // would read an OrbStack socket as Docker Desktop. Matching the
    // directory component rather than a full suffix keeps a non-default
    // Colima profile landing.
    if has_dir_component(path, ".orbstack") {
        Some(DockerFlavor::OrbStack)
    } else if has_dir_component(path, ".colima") {
        Some(DockerFlavor::Colima)
    } else if path.ends_with(".docker/run/docker.sock") {
        Some(DockerFlavor::DockerDesktop)
    } else {
        None
    }
}

fn has_dir_component(path: &Path, component: &str) -> bool {
    path.components().any(|part| part.as_os_str() == component)
}

/// Whether the daemon refused this exec because the image has no such
/// executable, rather than being unable to run one at all.
///
/// The daemon declines to start an exec whose executable is not in the image,
/// so a missing shell arrives as an API error rather than as a non-zero exit
/// status — but only an error the docker *server* answered with can mean that.
/// Every transport failure — a restarted Docker Desktop, a moved socket — is a
/// different variant, and matching those on text alone would read a bare ENOENT
/// (`DevError::Io` is `#[error(transparent)]`, so it stringifies to exactly "No
/// such file or directory") as an image without a shell, announcing readiness
/// for a container nothing can reach.
///
/// A server error is not enough on its own either, because the OCI runtime
/// reports every failure of the same start step through the same variant, and
/// several of them carry ENOENT without the executable being the reason: `error
/// setting cwd to "/srv/app": no such file or directory` for a `workspaceFolder`
/// the image does not have, `open /dev/pts/0: no such file or directory` for a
/// broken terminal. Nothing ran in either case, so the text has to be
/// attributable to the command itself: either the runtime says so outright
/// (`executable file not found in $PATH`), or the not-found is reported inside
/// the `exec: "<argv0>": …` clause that names the executable it tried.
fn reports_missing_command(error: &DevError) -> bool {
    let DevError::Bollard(bollard::errors::Error::DockerResponseServerError { message, .. }) =
        error.without_start_mark()
    else {
        return false;
    };
    let message = message.to_ascii_lowercase();
    if message.contains("executable file not found") {
        return true;
    }
    message
        .split_once("exec: ")
        .is_some_and(|(_, named)| named.contains("no such file or directory"))
}

/// A start the daemon answered with a refusal never started the process. A transport error
/// leaves that unknown, so it stays unmarked and the run is released.
fn start_refusal(error: bollard::errors::Error) -> DevError {
    if matches!(
        error,
        bollard::errors::Error::DockerResponseServerError { .. }
    ) {
        DevError::not_started(error)
    } else {
        error.into()
    }
}

/// How long an interactive exec's status is waited for once its streams close.
///
/// Only spent when the streams outlive the process's own exit record, which is
/// milliseconds in practice — the shell exits as soon as it sees the EOF that
/// ended the session. A budget rather than an unbounded wait so a process that
/// keeps running with no stdin cannot park `dev shell` forever.
pub(crate) const EXEC_STATUS_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// How long output is still drained after the poll sees the process stopped.
///
/// Docker can keep an exec's stream open after the process exits while stdin
/// is attached, so the stream's own end cannot be relied on. The last frames
/// may still be in flight when the poll fires, so they get this long to land.
const EXIT_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

/// The first and the longest wait between `wait_until_exec_stops` polls.
const STOP_POLL_FIRST: std::time::Duration = std::time::Duration::from_millis(100);
const STOP_POLL_MAX: std::time::Duration = std::time::Duration::from_secs(1);

/// How often `wait_until_exec_stops` asks whether an exec has stopped.
#[derive(Debug, Clone, Copy)]
enum StopPoll {
    /// Every `STOP_POLL_FIRST`: a shell's exit is waited on by a person at
    /// the terminal, so a backed-off poll would be up to a second of lag.
    Fixed,
    /// Doubling up to `STOP_POLL_MAX`: a piped `sshd -i` lives as long as its
    /// ssh session, so it is not inspected ten times a second for hours.
    Backoff,
}

impl StopPoll {
    fn next(self, delay: std::time::Duration) -> std::time::Duration {
        match self {
            Self::Fixed => delay,
            Self::Backoff => doubled_up_to(delay, STOP_POLL_MAX),
        }
    }
}

fn doubled_up_to(delay: std::time::Duration, cap: std::time::Duration) -> std::time::Duration {
    (delay * 2).min(cap)
}

/// The first and the longest wait between `recorded_exec_status` reads. The
/// status is usually recorded within milliseconds of the exit, so the first
/// retries come quickly and only a slow daemon backs off to the cap.
const STATUS_POLL_FIRST: std::time::Duration = std::time::Duration::from_millis(5);
const STATUS_POLL_MAX: std::time::Duration = std::time::Duration::from_millis(50);

/// The waits between `recorded_exec_status` reads, in order.
fn status_poll_delays() -> impl Iterator<Item = std::time::Duration> {
    std::iter::successors(Some(STATUS_POLL_FIRST), |delay| {
        Some(doubled_up_to(*delay, STATUS_POLL_MAX))
    })
}

const INTERACTIVE_STOP_POLL: StopPoll = StopPoll::Fixed;
const PIPED_STOP_POLL: StopPoll = StopPoll::Backoff;

/// The exit code an `inspect_exec` reply carries, if it carries a final one.
///
/// `None` means "ask again": docker reports a still-running exec with no code,
/// and records the code slightly after the process ends, so both states are
/// answers about an exec that has not finished being reported rather than an
/// exec that succeeded.
fn recorded_exit_code(running: Option<bool>, exit_code: Option<i64>) -> Option<i32> {
    if running == Some(true) {
        return None;
    }
    exit_code.map(|code| code as i32)
}

/// Which of an exec's streams are attached, and whether it runs on a tty.
#[derive(Clone, Copy)]
struct ExecStreams {
    attach_stdin: bool,
    attach_stdout: bool,
    attach_stderr: bool,
    tty: bool,
}

/// How much of a failing build's output to keep for the error report.
const BUILD_TAIL_CHUNKS: usize = 200;

/// Record a chunk of build output, dropping the oldest once the cap is reached.
fn record_build_output(tail: &mut VecDeque<String>, chunk: &str) {
    if chunk.is_empty() {
        return;
    }
    if tail.len() == BUILD_TAIL_CHUNKS {
        tail.pop_front();
    }
    tail.push_back(chunk.to_string());
}

/// Print the buffered build output so a failing step's error is visible without `-v`.
fn dump_build_tail(tail: &VecDeque<String>) {
    if tail.is_empty() {
        return;
    }
    eprintln!("--- build output (last {} chunks) ---", tail.len());
    for chunk in tail {
        eprint!("{chunk}");
    }
    eprintln!("--- end build output ---");
}

/// The [`SessionPeer`] an interactive exec binds `PasteBridge` to: resize forwards
/// SIGWINCH onto the same exec, and `copy_in` streams a paste's bytes into the
/// container through a one-off exec running as the session user.
///
/// Holds a borrow, not an owned `Docker` client, so `copy_in` shares
/// `BollardRuntime::copy_into_container` with Podman's peer instead of building a
/// fresh wrapper per call.
pub(crate) struct DockerSessionPeer<'a> {
    bollard: &'a BollardRuntime,
    container: String,
    exec_id: String,
    user: Option<String>,
}

impl SessionPeer for DockerSessionPeer<'_> {
    fn resize(&self, cols: u16, rows: u16) -> UnitFut<'_> {
        Box::pin(async move {
            let _ = self
                .bollard
                .client
                .resize_exec(
                    &self.exec_id,
                    ResizeExecOptions {
                        height: rows,
                        width: cols,
                    },
                )
                .await;
        })
    }

    fn copy_in<'a>(&'a self, bytes: Vec<u8>, target: &'a str) -> BoxFut<'a, ()> {
        Box::pin(async move {
            self.bollard
                .copy_into_container(&self.container, self.user.as_deref(), bytes, target)
                .await
        })
    }
}

impl BollardRuntime {
    /// Writes `bytes` to `target` inside `container` through a one-off, non-tty exec
    /// running as `user`. Shared by the interactive session's paste bridge and,
    /// through `self.0`, by Podman's.
    pub(crate) async fn copy_into_container(
        &self,
        container: &str,
        user: Option<&str>,
        bytes: Vec<u8>,
        target: &str,
    ) -> Result<(), DevError> {
        use futures_util::StreamExt;

        let exec = self
            .client
            .create_exec(
                container,
                CreateExecOptions {
                    cmd: Some(paste_bridge::receive_file_command(target)),
                    attach_stdin: Some(true),
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    tty: Some(false),
                    user: user.map(str::to_string),
                    ..Default::default()
                },
            )
            .await?;
        let start = self.client.start_exec(&exec.id, None).await?;
        let (mut output, mut input) = Self::attached_streams(start)?;

        input
            .write_all(&bytes)
            .await
            .map_err(|e| DevError::Runtime(format!("write: {e}")))?;
        input
            .shutdown()
            .await
            .map_err(|e| DevError::Runtime(format!("close stdin: {e}")))?;
        let mut stderr = String::new();
        while let Some(msg) = output.next().await {
            if let Ok(bollard::container::LogOutput::StdErr { message }) = msg {
                stderr.push_str(&String::from_utf8_lossy(&message));
            }
        }
        let info = self.client.inspect_exec(&exec.id).await?;
        match info.exit_code {
            Some(0) => Ok(()),
            code => Err(DevError::Runtime(format!(
                "exit {}: {}",
                code.map_or("unknown".to_string(), |c| c.to_string()),
                stderr.trim()
            ))),
        }
    }
}

impl BollardRuntime {
    /// Connect to a specific socket path.
    pub fn connect_to_socket(socket: &str) -> Result<Self, DevError> {
        let client = Docker::connect_with_socket(socket, 120, bollard::API_DEFAULT_VERSION)
            .map_err(|e| DevError::Runtime(format!("Failed to connect to {socket}: {e}")))?;
        Ok(Self {
            client,
            socket: socket.to_string(),
            detected: OnceLock::new(),
        })
    }

    /// The socket this client was built against, exactly as given to
    /// `connect_to_socket` — no canonicalization, so flavor detection can
    /// match on the path's shape (`.colima/default/docker.sock` and friends).
    pub fn socket_path(&self) -> &str {
        &self.socket
    }

    /// Ping the daemon to confirm connectivity.
    pub async fn ping(&self) -> Result<(), DevError> {
        self.client
            .ping()
            .await
            .map_err(|e| DevError::Runtime(format!("Ping failed: {e}")))?;
        Ok(())
    }

    /// Ask the daemon for its own description of itself. A thin passthrough
    /// so `host_access.rs` can reach it without the client field leaving this
    /// module.
    pub(crate) async fn info(&self) -> Result<SystemInfo, bollard::errors::Error> {
        self.client.info().await
    }

    /// Probe the daemon once and cache the row. A second call is a no-op, so
    /// a repeat can never overwrite the cache with a different daemon's
    /// answer.
    async fn detect_host_access_impl(&self) {
        if self.detected.get().is_some() {
            return;
        }
        let detected = DetectedDaemon::probe(self).await;
        let _ = self.detected.set(detected);
    }

    async fn pull_image_impl(&self, image: &str) -> Result<(), DevError> {
        use futures_util::StreamExt;
        let opts = CreateImageOptions {
            from_image: Some(image.to_string()),
            ..Default::default()
        };
        // Pass a default (empty) DockerCredentials instead of None. When None
        // is passed, bollard sends an empty X-Registry-Auth header value which
        // Podman rejects as invalid JSON.
        let mut stream = self.client.create_image(
            Some(opts),
            None,
            Some(bollard::auth::DockerCredentials::default()),
        );
        while let Some(result) = stream.next().await {
            result?;
        }
        Ok(())
    }

    async fn build_image_impl(
        &self,
        dockerfile: &str,
        context: &Path,
        tag: &str,
        build_args: &HashMap<String, String>,
        no_cache: bool,
        verbose: bool,
    ) -> Result<(), DevError> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use futures_util::StreamExt;

        // Create a tar.gz archive of the build context with the Dockerfile injected.
        let buf = Vec::new();
        let encoder = GzEncoder::new(buf, Compression::default());
        let mut archive = tar::Builder::new(encoder);
        archive
            .append_dir_all(".", context)
            .map_err(|e| DevError::BuildFailed(format!("Failed to archive context: {e}")))?;

        // Inject the Dockerfile content into the archive so the daemon can find it.
        let dockerfile_bytes = dockerfile.as_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_size(dockerfile_bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive
            .append_data(&mut header, "Dockerfile", dockerfile_bytes)
            .map_err(|e| {
                DevError::BuildFailed(format!("Failed to add Dockerfile to archive: {e}"))
            })?;

        let encoder = archive
            .into_inner()
            .map_err(|e| DevError::BuildFailed(format!("Failed to finalize archive: {e}")))?;
        let compressed = encoder
            .finish()
            .map_err(|e| DevError::BuildFailed(format!("Failed to compress context: {e}")))?;

        // When the Dockerfile uses a BuildKit syntax directive (e.g.
        // `# syntax=docker/dockerfile:1`) or BuildKit features like
        // `RUN --mount=`, request the BuildKit builder. Bollard defaults
        // to BuilderV1 which explicitly forces the legacy builder—even on
        // Docker 23+ where BuildKit is otherwise the default—and the
        // legacy builder cannot handle RUN --mount.
        let needs_buildkit = dockerfile.starts_with("# syntax=") || dockerfile.contains("--mount=");
        let version = if needs_buildkit {
            BuilderVersion::BuilderBuildKit
        } else {
            BuilderVersion::BuilderV1
        };

        let is_buildkit = version == BuilderVersion::BuilderBuildKit;

        let mut opts = BuildImageOptions {
            dockerfile: "Dockerfile".to_string(),
            t: Some(tag.to_string()),
            nocache: no_cache,
            rm: true,
            buildargs: Some(build_args.clone()),
            version,
            ..Default::default()
        };

        // BuildKit requires a unique gRPC session ID for client-daemon communication.
        if is_buildkit {
            opts.session = Some(format!("dev-{}", std::process::id()));
        }

        // Pass an empty credentials map instead of None. When None is passed,
        // bollard sends an empty X-Registry-Config header value which Podman
        // rejects as invalid JSON.
        let body = bollard::body_full(compressed.into());
        let mut stream = self
            .client
            .build_image(opts, Some(HashMap::new()), Some(body));
        // Without `-v` the build output is dropped as it streams by, which leaves a
        // failing feature install.sh reported as nothing but Docker's exit code.
        // Keep the tail so the failure can be printed with the output that caused it.
        let mut tail: VecDeque<String> = VecDeque::new();
        while let Some(result) = stream.next().await {
            let info = match result {
                Ok(info) => info,
                Err(e) => {
                    dump_build_tail(&tail);
                    return Err(DevError::BuildFailed(format!("Docker stream error: {e}")));
                }
            };
            if let Some(ref stream_text) = info.stream {
                if verbose {
                    eprint!("{stream_text}");
                } else {
                    record_build_output(&mut tail, stream_text);
                }
            }
            // Check for BuildKit trace messages with vertex errors or log output.
            if is_buildkit
                && let Some(bollard::models::BuildInfoAux::BuildKit(ref status)) = info.aux
            {
                for vertex in &status.vertexes {
                    if !vertex.error.is_empty() {
                        dump_build_tail(&tail);
                        return Err(DevError::BuildFailed(vertex.error.clone()));
                    }
                }
                for log in &status.logs {
                    let text = String::from_utf8_lossy(&log.msg);
                    if verbose {
                        eprint!("{text}");
                    } else {
                        record_build_output(&mut tail, &text);
                    }
                }
            }
            if let Some(ref detail) = info.error_detail {
                let msg = detail.message.clone().unwrap_or_default();
                if !msg.is_empty() {
                    dump_build_tail(&tail);
                    return Err(DevError::BuildFailed(msg));
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn create_container_impl(
        &self,
        config: &ContainerConfig,
    ) -> Result<String, DevError> {
        let container_config = Self::to_create_body(config);

        let opts = CreateContainerOptions {
            name: Some(config.name.clone()),
            ..Default::default()
        };

        let response = self
            .client
            .create_container(Some(opts), container_config)
            .await?;

        Ok(response.id)
    }

    /// Bind-mount strings in `source:target[:ro]` form, in mount order:
    /// feature/config binds, then named volumes, then the workspace mount.
    fn build_binds(config: &ContainerConfig) -> Vec<String> {
        let mut binds = Vec::new();
        for m in &config.mounts {
            let ro = if m.readonly { ":ro" } else { "" };
            binds.push(format!("{}:{}{ro}", m.source.display(), m.target));
        }
        for v in &config.volumes {
            let ro = if v.readonly { ":ro" } else { "" };
            binds.push(format!("{}:{}{ro}", v.name, v.target));
        }
        if let Some(ws) = &config.workspace_mount {
            binds.push(format!("{}:{}", ws.source.display(), ws.target));
        }
        binds
    }

    /// Tmpfs mounts as a target → `size=…,mode=…` options map, the shape
    /// `HostConfig.tmpfs` expects.
    fn build_tmpfs(config: &ContainerConfig) -> HashMap<String, String> {
        config
            .tmpfs
            .iter()
            .map(|t| {
                let opts: Vec<String> = t
                    .size
                    .iter()
                    .map(|s| format!("size={s}"))
                    .chain(t.mode.iter().map(|m| format!("mode={m}")))
                    .collect();
                (t.target.clone(), opts.join(","))
            })
            .collect()
    }

    fn build_port_bindings(
        config: &ContainerConfig,
    ) -> HashMap<String, Option<Vec<bollard::models::PortBinding>>> {
        config
            .ports
            .iter()
            .map(|p| {
                (
                    format!("{}/tcp", p.container),
                    Some(vec![bollard::models::PortBinding {
                        host_ip: Some("127.0.0.1".to_string()),
                        host_port: Some(p.host.to_string()),
                    }]),
                )
            })
            .collect()
    }

    /// Build the `HostConfig` portion of the create body: mounts, ports and
    /// the container-visible flags that live under it.
    fn build_host_config(config: &ContainerConfig) -> bollard::models::HostConfig {
        let tmpfs = Self::build_tmpfs(config);

        bollard::models::HostConfig {
            binds: Some(Self::build_binds(config)),
            tmpfs: (!tmpfs.is_empty()).then_some(tmpfs),
            port_bindings: Some(Self::build_port_bindings(config)),
            init: if config.init { Some(true) } else { None },
            privileged: if config.privileged { Some(true) } else { None },
            cap_add: if config.cap_add.is_empty() {
                None
            } else {
                Some(config.cap_add.clone())
            },
            security_opt: if config.security_opt.is_empty() {
                None
            } else {
                Some(config.security_opt.clone())
            },
            userns_mode: config.userns_mode.clone(),
            memory: config.memory,
            memory_swap: config.memory_swap,
            nano_cpus: config.cpus,
            extra_hosts: if config.extra_hosts.is_empty() {
                None
            } else {
                Some(config.extra_hosts.clone())
            },
            ..Default::default()
        }
    }

    /// Build the daemon-facing create body from our generic container config.
    fn to_create_body(config: &ContainerConfig) -> ContainerCreateBody {
        let env: Vec<String> = config.env.iter().map(|(k, v)| format!("{k}={v}")).collect();

        let exposed_ports: Vec<String> = config
            .ports
            .iter()
            .map(|p| format!("{}/tcp", p.container))
            .collect();

        let host_config = Self::build_host_config(config);

        let labels: HashMap<&str, &str> = config
            .labels
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        ContainerCreateBody {
            image: Some(config.image.clone()),
            labels: Some(
                labels
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            ),
            env: Some(env),
            exposed_ports: Some(exposed_ports),
            // The resolved workspaceFolder becomes the container's WorkingDir,
            // which every `docker exec` without an explicit one inherits — so
            // lifecycle hooks and `dev exec` run where the devcontainer spec
            // says they should, matching the Apple runtime.
            working_dir: config.workspace_folder.clone(),
            host_config: Some(host_config),
            entrypoint: config.entrypoint.clone(),
            // The keep-alive is always the command. Feature entrypoints are
            // `exec "$@"` wrappers, so with an entrypoint chain set the final
            // wrapper execs `sleep infinity` and the container stays up.
            cmd: Some(vec!["sleep".to_string(), "infinity".to_string()]),
            ..Default::default()
        }
    }

    async fn start_container_impl(&self, id: &str) -> Result<(), DevError> {
        self.client
            .start_container(id, None::<StartContainerOptions>)
            .await?;
        Ok(())
    }

    async fn stop_container_impl(&self, id: &str) -> Result<(), DevError> {
        self.client
            .stop_container(
                id,
                Some(StopContainerOptions {
                    t: Some(10),
                    ..Default::default()
                }),
            )
            .await?;
        Ok(())
    }

    async fn remove_container_impl(&self, id: &str) -> Result<(), DevError> {
        self.client
            .remove_container(
                id,
                Some(RemoveContainerOptions {
                    force: true,
                    ..Default::default()
                }),
            )
            .await?;
        Ok(())
    }

    fn create_exec_options(
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[String],
        streams: ExecStreams,
    ) -> CreateExecOptions<String> {
        CreateExecOptions {
            cmd: Some(cmd.to_vec()),
            attach_stdin: Some(streams.attach_stdin),
            attach_stdout: Some(streams.attach_stdout),
            attach_stderr: Some(streams.attach_stderr),
            tty: Some(streams.tty),
            user: user.map(|u| u.to_string()),
            working_dir: workdir.map(|d| d.to_string()),
            env: (!env.is_empty()).then(|| env.to_vec()),
            ..Default::default()
        }
    }

    /// The two attached streams of a started exec, or the "detached
    /// unexpectedly" error every attach site here reports the same way.
    fn attached_streams(start: StartExecResults) -> Result<(ExecOutput, ExecInput), DevError> {
        match start {
            StartExecResults::Attached { output, input } => Ok((output, input)),
            StartExecResults::Detached => Err(DevError::Runtime(
                "exec session detached unexpectedly".into(),
            )),
        }
    }

    async fn exec_impl(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[String],
    ) -> Result<ExecResult, DevError> {
        use futures_util::StreamExt;

        let exec = self
            .client
            .create_exec(
                id,
                Self::create_exec_options(
                    cmd,
                    user,
                    workdir,
                    env,
                    ExecStreams {
                        attach_stdin: false,
                        attach_stdout: true,
                        attach_stderr: true,
                        tty: false,
                    },
                ),
            )
            .await?;

        let mut stdout = String::new();
        let mut stderr = String::new();

        let start = self.client.start_exec(&exec.id, None).await?;
        if let StartExecResults::Attached { mut output, .. } = start {
            while let Some(msg) = output.next().await {
                let msg = msg?;
                match msg {
                    bollard::container::LogOutput::StdOut { message } => {
                        stdout.push_str(&String::from_utf8_lossy(&message));
                    }
                    bollard::container::LogOutput::StdErr { message } => {
                        stderr.push_str(&String::from_utf8_lossy(&message));
                    }
                    _ => {}
                }
            }
        }

        let inspect = self.client.inspect_exec(&exec.id).await?;
        let exit_code = inspect.exit_code.unwrap_or(-1) as i32;

        Ok(ExecResult {
            exit_code,
            stdout,
            stderr,
        })
    }

    fn exec_interactive_with(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[(String, SecretValue)],
        keys: KeyHandling,
    ) -> BoxFut<'_, i32> {
        let id = id.to_string();
        let cmd = cmd.to_vec();
        let user = user.map(|u| u.to_string());
        let workdir = workdir.map(|d| d.to_string());
        let env = env_assignments(env);
        Box::pin(async move {
            self.exec_interactive_impl(&id, &cmd, user.as_deref(), workdir.as_deref(), &env, keys)
                .await
        })
    }

    async fn exec_interactive_impl(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[String],
        keys: KeyHandling,
    ) -> Result<i32, DevError> {
        let streams = ExecStreams {
            attach_stdin: true,
            attach_stdout: true,
            attach_stderr: true,
            tty: true,
        };
        let exec = self
            .client
            .create_exec(
                id,
                Self::create_exec_options(cmd, user, workdir, env, streams),
            )
            .await
            .map_err(DevError::not_started)?;

        // Put the local terminal into raw mode so keystrokes (tab, arrows,
        // ctrl-sequences) are forwarded to the container unprocessed.
        let _raw_guard = RawModeGuard::enter().map_err(DevError::not_started)?;

        // A detached exec has no terminal to attach; `attached_streams`
        // returning early here (rather than falling through to
        // `recorded_exec_status`) drops the guard and restores the terminal
        // instead of reporting a status for a session that never had one.
        let start = self
            .client
            .start_exec(&exec.id, None)
            .await
            .map_err(start_refusal)?;
        let (output, input) = Self::attached_streams(start)?;
        let peer = DockerSessionPeer {
            bollard: self,
            container: id.to_string(),
            exec_id: exec.id.clone(),
            user: user.map(str::to_string),
        };

        let mut stdin = StdinReader::spawn()?;
        let mut host = HostTerminal::for_process(stdin.chunks())?;
        self.relay_until_exec_stops(&mut host, input, output, &peer, keys)
            .await?;

        let exit_code = self.recorded_exec_status(&exec.id).await?;

        // _raw_guard is dropped here, restoring the terminal.
        Ok(exit_code)
    }

    /// Relay the session until the relay ends or the exec stops, whichever
    /// comes first.
    async fn relay_until_exec_stops(
        &self,
        host: &mut HostTerminal<'_, tokio::io::Stdout>,
        input: ExecInput,
        output: ExecOutput,
        peer: &DockerSessionPeer<'_>,
        keys: KeyHandling,
    ) -> Result<(), DevError> {
        let output = LogOutputStream {
            inner: output,
            buffer: bytes::BytesMut::new(),
        };
        // `relay_terminal` sends the initial resize itself and owns `input`,
        // so dropping its future on either arm of this `select!` is what
        // gives the container's shell its own EOF.
        tokio::select! {
            result = relay_terminal(host, input, output, peer, keys) => {
                result?;
            }
            () = self.wait_until_exec_stops(&peer.exec_id, INTERACTIVE_STOP_POLL) => {}
        }
        Ok(())
    }

    /// The second `select!` arm in `relay_until_exec_stops`: wakes the session
    /// when the shell exits while docker keeps the stream open (stdin still
    /// attached). Distinct from `recorded_exec_status`'s bounded wait below,
    /// which is the final status read once the session is already over.
    async fn wait_until_exec_stops(&self, exec_id: &str, poll: StopPoll) {
        let mut delay = STOP_POLL_FIRST;
        loop {
            tokio::time::sleep(delay).await;
            if let Ok(info) = self.client.inspect_exec(exec_id).await
                && info.running == Some(false)
            {
                return;
            }
            delay = poll.next(delay);
        }
    }

    /// The status the interactive exec finished with.
    ///
    /// The relay loop can end while the process is still running: a piped or
    /// redirected stdin reaches EOF, which ends `relay_terminal` and wins the
    /// `select!` above, and only then does dropping the input half give the
    /// container's shell its own EOF. Reading `inspect_exec` once at that
    /// moment answers `running: true` with no code recorded, so the status is
    /// polled until docker has one. `dev shell` turns this into its own exit
    /// status, so neither a transport failure nor a status docker never
    /// recorded may pass for success.
    async fn recorded_exec_status(&self, exec_id: &str) -> Result<i32, DevError> {
        let deadline = tokio::time::Instant::now() + EXEC_STATUS_BUDGET;
        let mut delays = status_poll_delays();
        loop {
            let info = self.client.inspect_exec(exec_id).await?;
            if let Some(code) = recorded_exit_code(info.running, info.exit_code) {
                return Ok(code);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(DevError::Runtime(format!(
                    "the exec ended but docker reported no exit status for it within {}s",
                    EXEC_STATUS_BUDGET.as_secs()
                )));
            }
            tokio::time::sleep(delays.next().unwrap_or(STATUS_POLL_MAX)).await;
        }
    }

    async fn exec_attached_impl(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
    ) -> Result<AttachedExec, DevError> {
        let exec = self
            .client
            .create_exec(
                id,
                CreateExecOptions {
                    cmd: Some(cmd.to_vec()),
                    attach_stdin: Some(true),
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    tty: Some(false),
                    user: user.map(|u| u.to_string()),
                    ..Default::default()
                },
            )
            .await?;

        let start = self.client.start_exec(&exec.id, None).await?;
        let (output, input) = Self::attached_streams(start)?;
        Ok(AttachedExec {
            stdin: input,
            stdout: Box::pin(LogOutputStream {
                inner: output,
                buffer: bytes::BytesMut::new(),
            }),
        })
    }

    /// Stream a container's logs as bytes. The bollard stream is forwarded
    /// through a duplex pipe by a spawned task, so the returned reader owns no
    /// borrow of the client and outlives this call.
    pub fn container_logs(
        &self,
        id: &str,
        follow: bool,
        tail: Option<u32>,
    ) -> BoxFut<'_, Box<dyn tokio::io::AsyncRead + Send + Unpin>> {
        let client = self.client.clone();
        let id = id.to_string();
        Box::pin(async move {
            let mut opts = bollard::query_parameters::LogsOptionsBuilder::new()
                .stdout(true)
                .stderr(true)
                .follow(follow);
            if let Some(n) = tail {
                opts = opts.tail(&n.to_string());
            }
            let (writer, reader) = tokio::io::duplex(64 * 1024);
            tokio::spawn(forward_log_stream(client, id, opts.build(), writer));
            Ok(Box::new(reader) as Box<dyn tokio::io::AsyncRead + Send + Unpin>)
        })
    }

    pub fn list_images(&self) -> BoxFut<'_, Vec<ImageInfo>> {
        Box::pin(async move {
            let images = self
                .client
                .list_images(None::<bollard::query_parameters::ListImagesOptions>)
                .await?;
            Ok(images
                .into_iter()
                .map(|i| ImageInfo {
                    id: i.id,
                    repo_tags: i.repo_tags,
                    labels: i.labels,
                })
                .collect())
        })
    }

    pub fn remove_image(&self, image: &str) -> BoxFut<'_, ()> {
        let image = image.to_string();
        Box::pin(async move {
            self.client
                .remove_image(
                    &image,
                    None::<bollard::query_parameters::RemoveImageOptions>,
                    None,
                )
                .await?;
            Ok(())
        })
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
        let PipedStdio {
            stdin,
            mut stdout,
            mut stderr,
            unrecorded: _,
        } = stdio;
        let streams = ExecStreams {
            attach_stdin: stdin.is_some(),
            attach_stdout: true,
            attach_stderr: true,
            tty: false,
        };
        let exec = self
            .client
            .create_exec(
                id,
                Self::create_exec_options(cmd, user, workdir, env, streams),
            )
            .await
            .map_err(DevError::not_started)?;
        let start = self
            .client
            .start_exec(&exec.id, None)
            .await
            .map_err(start_refusal)?;
        let (output, input) = Self::attached_streams(start)?;

        let pump = stdin.map(|stdin| tokio::spawn(forward_stdin(stdin, input)));
        let attended = self
            .attend_piped_exec(&exec.id, output, &mut stdout, &mut stderr)
            .await;
        // The caller's stdin may never end, so the pump is dropped, not awaited.
        if let Some(pump) = pump {
            pump.abort();
        }
        attended?;

        self.recorded_exec_status(&exec.id).await
    }

    /// Relay the exec's output until its stream ends or the process stops. A
    /// failed relay ends it at once, without waiting for the process.
    async fn attend_piped_exec(
        &self,
        exec_id: &str,
        output: ExecOutput,
        stdout: &mut (dyn AsyncWrite + Send + Unpin),
        stderr: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<(), DevError> {
        let demux = demux_exec_output(output, stdout, stderr);
        tokio::pin!(demux);
        tokio::select! {
            result = &mut demux => result?,
            () = self.wait_until_exec_stops(exec_id, PIPED_STOP_POLL) => {
                if let Ok(result) = tokio::time::timeout(EXIT_DRAIN_GRACE, &mut demux).await {
                    result?;
                }
            }
        }
        Ok(())
    }

    async fn container_env_impl(&self, id: &str) -> Result<Vec<String>, DevError> {
        let resp = self.client.inspect_container(id, None).await?;
        Ok(resp.config.and_then(|c| c.env).unwrap_or_default())
    }

    #[allow(dead_code)]
    async fn inspect_container_impl(&self, id: &str) -> Result<ContainerInfo, DevError> {
        let resp = self.client.inspect_container(id, None).await?;

        let state = match resp.state.and_then(|s| s.running) {
            Some(true) => ContainerState::Running,
            _ => ContainerState::Stopped,
        };

        let labels = resp
            .config
            .as_ref()
            .and_then(|c| c.labels.clone())
            .unwrap_or_default();

        let image = resp
            .config
            .as_ref()
            .and_then(|c| c.image.clone())
            .unwrap_or_default();

        let name = resp
            .name
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_string();

        let ports = resp
            .network_settings
            .and_then(|n| n.ports)
            .map(|map| ports_from_port_map(&map))
            .unwrap_or_default();

        Ok(ContainerInfo {
            id: resp.id.unwrap_or_default(),
            name,
            state,
            labels,
            image,
            ports,
        })
    }

    async fn list_containers_impl(
        &self,
        label_filters: &[String],
    ) -> Result<Vec<ContainerInfo>, DevError> {
        let filters: HashMap<String, Vec<String>> =
            HashMap::from([("label".to_string(), label_filters.to_vec())]);
        let opts = ListContainersOptions {
            all: true,
            filters: Some(filters),
            ..Default::default()
        };

        let containers = self.client.list_containers(Some(opts)).await?;
        let mut result = Vec::new();

        for c in containers {
            let state = match c.state {
                Some(bollard::models::ContainerSummaryStateEnum::RUNNING) => {
                    ContainerState::Running
                }
                _ => ContainerState::Stopped,
            };

            let name = c
                .names
                .as_ref()
                .and_then(|n| n.first())
                .map(|n| n.trim_start_matches('/').to_string())
                .unwrap_or_default();

            result.push(ContainerInfo {
                id: c.id.unwrap_or_default(),
                name,
                state,
                labels: c.labels.unwrap_or_default(),
                image: c.image.unwrap_or_default(),
                ports: ports_from_summaries(c.ports.as_deref().unwrap_or_default()),
            });
        }

        Ok(result)
    }

    async fn inspect_image_metadata_impl(&self, image: &str) -> Result<ImageMetadata, DevError> {
        let inspect = match self.client.inspect_image(image).await {
            Ok(v) => v,
            Err(_) => return Ok(ImageMetadata::default()),
        };

        let config = match inspect.config {
            Some(c) => c,
            None => return Ok(ImageMetadata::default()),
        };

        let mut remote_user: Option<String> = None;
        let mut container_user: Option<String> = None;
        let mut metadata_entries: Vec<serde_json::Value> = Vec::new();

        // Parse the devcontainer.metadata label (JSON array or single object).
        if let Some(ref labels) = config.labels
            && let Some(raw) = labels.get("devcontainer.metadata")
        {
            if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(raw) {
                metadata_entries = arr;
            } else if let Ok(obj) = serde_json::from_str::<serde_json::Value>(raw) {
                metadata_entries = vec![obj];
            }

            // Later entries win.
            for entry in &metadata_entries {
                if let Some(u) = entry.get("remoteUser").and_then(|v| v.as_str()) {
                    remote_user = Some(u.to_string());
                }
                if let Some(u) = entry.get("containerUser").and_then(|v| v.as_str()) {
                    container_user = Some(u.to_string());
                }
            }
        }

        // Fall back to the Dockerfile USER instruction for container_user.
        if container_user.is_none()
            && let Some(ref user) = config.user
        {
            let user = user.trim();
            if !user.is_empty() {
                container_user = Some(user.to_string());
            }
        }

        Ok(ImageMetadata {
            remote_user,
            container_user,
            metadata_entries,
            env: Vec::new(),
        })
    }
}

impl ContainerRuntime for BollardRuntime {
    fn runtime_name(&self) -> &'static str {
        "docker"
    }

    fn copy_in<'a>(
        &'a self,
        id: &'a str,
        user: Option<&'a str>,
        bytes: Vec<u8>,
        target: &'a str,
    ) -> BoxFut<'a, ()> {
        Box::pin(self.copy_into_container(id, user, bytes, target))
    }

    fn exec_piped(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[(String, SecretValue)],
        mut stdio: PipedStdio,
    ) -> BoxFut<'_, i32> {
        // Docker cannot stop the run, so it lets go at once and exec does not
        // wait on a stop nobody will make.
        drop(stdio.unrecorded.take());
        let id = id.to_string();
        let cmd = cmd.to_vec();
        let user = user.map(str::to_string);
        let workdir = workdir.map(str::to_string);
        let env = env_assignments(env);
        Box::pin(async move {
            self.exec_piped_impl(&id, &cmd, user.as_deref(), workdir.as_deref(), &env, stdio)
                .await
        })
    }

    fn container_env(&self, id: &str) -> BoxFut<'_, Vec<String>> {
        let id = id.to_string();
        Box::pin(async move { self.container_env_impl(&id).await })
    }

    fn pull_image(&self, image: &str) -> BoxFut<'_, ()> {
        let image = image.to_string();
        Box::pin(async move { self.pull_image_impl(&image).await })
    }

    fn build_image(
        &self,
        dockerfile: &str,
        context: &Path,
        tag: &str,
        build_args: &HashMap<String, String>,
        no_cache: bool,
        verbose: bool,
    ) -> BoxFut<'_, ()> {
        let dockerfile = dockerfile.to_string();
        let context = context.to_path_buf();
        let tag = tag.to_string();
        let build_args = build_args.clone();
        Box::pin(async move {
            self.build_image_impl(&dockerfile, &context, &tag, &build_args, no_cache, verbose)
                .await
        })
    }

    fn create_container(&self, config: &ContainerConfig) -> BoxFut<'_, String> {
        let config = config.clone();
        Box::pin(async move { self.create_container_impl(&config).await })
    }

    fn start_container(&self, id: &str) -> BoxFut<'_, ()> {
        let id = id.to_string();
        Box::pin(async move { self.start_container_impl(&id).await })
    }

    fn stop_container(&self, id: &str) -> BoxFut<'_, ()> {
        let id = id.to_string();
        Box::pin(async move { self.stop_container_impl(&id).await })
    }

    fn remove_container(&self, id: &str) -> BoxFut<'_, ()> {
        let id = id.to_string();
        Box::pin(async move { self.remove_container_impl(&id).await })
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
        reports_missing_command(error)
    }

    fn exec_interactive(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[(String, SecretValue)],
    ) -> BoxFut<'_, i32> {
        self.exec_interactive_with(id, cmd, user, workdir, env, KeyHandling::Rewrite)
    }

    fn exec_interactive_raw(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[(String, SecretValue)],
        _unrecorded: Option<UnrecordedRun>,
    ) -> BoxFut<'_, i32> {
        self.exec_interactive_with(id, cmd, user, workdir, env, KeyHandling::Raw)
    }

    fn inspect_container(&self, id: &str) -> BoxFut<'_, ContainerInfo> {
        let id = id.to_string();
        Box::pin(async move { self.inspect_container_impl(&id).await })
    }

    fn list_containers(&self, label_filters: &[String]) -> BoxFut<'_, Vec<ContainerInfo>> {
        let label_filters = label_filters.to_vec();
        Box::pin(async move { self.list_containers_impl(&label_filters).await })
    }

    fn image_exists(&self, image: &str) -> BoxFut<'_, bool> {
        let image = image.to_string();
        Box::pin(async move { Ok(self.client.inspect_image(&image).await.is_ok()) })
    }

    fn inspect_image_metadata(&self, image: &str) -> BoxFut<'_, ImageMetadata> {
        let image = image.to_string();
        Box::pin(async move { self.inspect_image_metadata_impl(&image).await })
    }

    fn exec_attached(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
    ) -> BoxFut<'_, AttachedExec> {
        let id = id.to_string();
        let cmd = cmd.to_vec();
        let user = user.map(|u| u.to_string());
        Box::pin(async move { self.exec_attached_impl(&id, &cmd, user.as_deref()).await })
    }

    fn host_access(&self) -> HostAccess {
        self.detected
            .get()
            .map_or(HostAccess::unknown(), |detected| detected.access)
    }

    fn detect_host_access(&self) -> UnitFut<'_> {
        Box::pin(self.detect_host_access_impl())
    }

    fn daemon_version(&self) -> Option<&str> {
        self.detected.get()?.version.as_deref()
    }
}

/// Docker-specific runtime (uses default Docker socket).
pub struct DockerRuntime(pub(crate) BollardRuntime);

impl DockerRuntime {
    /// Connect to a specific docker-API socket path. Socket discovery
    /// (`connect_docker_runtime` in `src/runtime/mod.rs`) is what picks the
    /// path in production; tests build directly against a stand-in socket.
    pub fn connect_to_socket(socket: &str) -> Result<Self, DevError> {
        Ok(Self(BollardRuntime::connect_to_socket(socket)?))
    }

    pub async fn ping(&self) -> Result<(), DevError> {
        self.0.ping().await
    }

    /// Production reaches the socket through
    /// [`ContainerRuntime::socket_path`]; this is the concrete-type route a
    /// test uses before the runtime is boxed.
    #[cfg(test)]
    pub fn socket_path(&self) -> &str {
        self.0.socket_path()
    }
}

impl ContainerRuntime for DockerRuntime {
    fn runtime_name(&self) -> &'static str {
        "docker"
    }

    fn socket_path(&self) -> Option<&str> {
        Some(self.0.socket_path())
    }

    fn copy_in<'a>(
        &'a self,
        id: &'a str,
        user: Option<&'a str>,
        bytes: Vec<u8>,
        target: &'a str,
    ) -> BoxFut<'a, ()> {
        self.0.copy_in(id, user, bytes, target)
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
        self.0.exec_piped(id, cmd, user, workdir, env, stdio)
    }

    fn container_env(&self, id: &str) -> BoxFut<'_, Vec<String>> {
        self.0.container_env(id)
    }

    fn pull_image(&self, image: &str) -> BoxFut<'_, ()> {
        self.0.pull_image(image)
    }

    fn build_image(
        &self,
        dockerfile: &str,
        context: &Path,
        tag: &str,
        build_args: &HashMap<String, String>,
        no_cache: bool,
        verbose: bool,
    ) -> BoxFut<'_, ()> {
        self.0
            .build_image(dockerfile, context, tag, build_args, no_cache, verbose)
    }

    fn create_container(&self, config: &ContainerConfig) -> BoxFut<'_, String> {
        self.0.create_container(config)
    }

    fn start_container(&self, id: &str) -> BoxFut<'_, ()> {
        self.0.start_container(id)
    }

    fn stop_container(&self, id: &str) -> BoxFut<'_, ()> {
        self.0.stop_container(id)
    }

    fn remove_container(&self, id: &str) -> BoxFut<'_, ()> {
        self.0.remove_container(id)
    }

    fn exec(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[(String, SecretValue)],
    ) -> BoxFut<'_, ExecResult> {
        self.0.exec(id, cmd, user, workdir, env)
    }

    fn exec_reports_missing_command(&self, error: &DevError) -> bool {
        self.0.exec_reports_missing_command(error)
    }

    fn exec_interactive(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
        workdir: Option<&str>,
        env: &[(String, SecretValue)],
    ) -> BoxFut<'_, i32> {
        self.0.exec_interactive(id, cmd, user, workdir, env)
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
        self.0
            .exec_interactive_raw(id, cmd, user, workdir, env, unrecorded)
    }

    fn inspect_container(&self, id: &str) -> BoxFut<'_, ContainerInfo> {
        self.0.inspect_container(id)
    }

    fn list_containers(&self, label_filters: &[String]) -> BoxFut<'_, Vec<ContainerInfo>> {
        self.0.list_containers(label_filters)
    }

    fn image_exists(&self, image: &str) -> BoxFut<'_, bool> {
        self.0.image_exists(image)
    }

    fn container_logs(
        &self,
        id: &str,
        follow: bool,
        tail: Option<u32>,
    ) -> BoxFut<'_, Box<dyn tokio::io::AsyncRead + Send + Unpin>> {
        self.0.container_logs(id, follow, tail)
    }

    fn list_images(&self) -> BoxFut<'_, Vec<ImageInfo>> {
        self.0.list_images()
    }

    fn remove_image(&self, image: &str) -> BoxFut<'_, ()> {
        self.0.remove_image(image)
    }

    fn inspect_image_metadata(&self, image: &str) -> BoxFut<'_, ImageMetadata> {
        self.0.inspect_image_metadata(image)
    }

    fn exec_attached(
        &self,
        id: &str,
        cmd: &[String],
        user: Option<&str>,
    ) -> BoxFut<'_, AttachedExec> {
        self.0.exec_attached(id, cmd, user)
    }

    fn host_access(&self) -> HostAccess {
        self.0.host_access()
    }

    fn detect_host_access(&self) -> UnitFut<'_> {
        self.0.detect_host_access()
    }

    fn daemon_version(&self) -> Option<&str> {
        self.0.daemon_version()
    }
}

/// The published TCP ports in a container list entry.
fn ports_from_summaries(summaries: &[bollard::models::PortSummary]) -> Vec<PortMapping> {
    sorted_unique(
        summaries
            .iter()
            .filter(|p| p.typ == Some(bollard::models::PortSummaryTypeEnum::TCP))
            .filter_map(|p| {
                Some(PortMapping {
                    host: p.public_port?,
                    container: p.private_port,
                })
            })
            .collect(),
    )
}

/// The published TCP ports in an inspect's `NetworkSettings.Ports`, keyed `"3000/tcp"`.
fn ports_from_port_map(map: &bollard::models::PortMap) -> Vec<PortMapping> {
    let mut ports = Vec::new();
    for (key, bindings) in map {
        let Some(container) = key.strip_suffix("/tcp").and_then(|port| port.parse().ok()) else {
            continue;
        };
        for binding in bindings.iter().flatten() {
            if let Some(host) = binding.host_port.as_deref().and_then(|p| p.parse().ok()) {
                ports.push(PortMapping { host, container });
            }
        }
    }
    sorted_unique(ports)
}

/// Docker lists a port once per host address it binds (IPv4 and IPv6 alike).
fn sorted_unique(mut ports: Vec<PortMapping>) -> Vec<PortMapping> {
    ports.sort_by_key(|p| (p.host, p.container));
    ports.dedup();
    ports
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::WorkspaceMount;

    fn summary(
        public: Option<u16>,
        private: u16,
        typ: bollard::models::PortSummaryTypeEnum,
    ) -> bollard::models::PortSummary {
        bollard::models::PortSummary {
            ip: Some("0.0.0.0".to_string()),
            private_port: private,
            public_port: public,
            typ: Some(typ),
        }
    }

    /// Docker lists a published port once per host address, and an exposed
    /// but unpublished port with no public side at all.
    #[test]
    fn a_list_entry_yields_each_published_tcp_port_once() {
        use bollard::models::PortSummaryTypeEnum::{TCP, UDP};
        let summaries = [
            summary(Some(8080), 80, TCP),
            summary(Some(3000), 3000, TCP),
            summary(Some(3000), 3000, TCP),
            summary(None, 9000, TCP),
            summary(Some(5353), 53, UDP),
        ];

        assert_eq!(
            ports_from_summaries(&summaries),
            vec![
                PortMapping {
                    host: 3000,
                    container: 3000
                },
                PortMapping {
                    host: 8080,
                    container: 80
                },
            ]
        );
    }

    #[test]
    fn an_inspect_port_map_yields_each_published_tcp_port_once() {
        let binding = |port: &str| bollard::models::PortBinding {
            host_ip: Some("127.0.0.1".to_string()),
            host_port: Some(port.to_string()),
        };
        let map: bollard::models::PortMap = HashMap::from([
            (
                "80/tcp".to_string(),
                Some(vec![binding("8080"), binding("8080")]),
            ),
            ("9000/tcp".to_string(), None),
            ("53/udp".to_string(), Some(vec![binding("5353")])),
        ]);

        assert_eq!(
            ports_from_port_map(&map),
            vec![PortMapping {
                host: 8080,
                container: 80
            }]
        );
    }

    fn container_config(workspace_folder: Option<&str>) -> ContainerConfig {
        ContainerConfig {
            image: "ubuntu:24.04".to_string(),
            name: "vsc-test".to_string(),
            labels: HashMap::new(),
            env: HashMap::new(),
            mounts: vec![],
            volumes: vec![],
            tmpfs: vec![],
            ports: vec![],
            workspace_mount: Some(WorkspaceMount {
                source: std::path::PathBuf::from("/host/monorepo"),
                target: "/srv/app".to_string(),
            }),
            workspace_folder: workspace_folder.map(str::to_string),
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

    /// Tmpfs mounts land in `HostConfig.tmpfs` as a target → options map, not
    /// in `binds`.
    #[test]
    fn create_body_carries_tmpfs_mounts() {
        let mut config = container_config(None);
        config.tmpfs = vec![crate::runtime::TmpfsMount {
            target: "/tmp".to_string(),
            size: Some("2147483648".to_string()),
            mode: Some("1777".to_string()),
        }];

        let body = BollardRuntime::to_create_body(&config);
        let host = body.host_config.expect("host config");
        let tmpfs = host.tmpfs.expect("tmpfs map");
        assert_eq!(
            tmpfs.get("/tmp").map(String::as_str),
            Some("size=2147483648,mode=1777")
        );
        assert!(
            host.binds.unwrap().iter().all(|b| !b.contains("/tmp")),
            "tmpfs must not leak into binds"
        );
    }

    /// The container's `WorkingDir` is the resolved `workspaceFolder`, which
    /// may be a subdirectory of the workspace mount. Every `docker exec` that
    /// does not name its own working directory inherits this, so lifecycle
    /// hooks and `dev exec` run where the devcontainer spec says — the same
    /// place the Apple runtime uses.
    #[test]
    fn create_body_runs_in_the_resolved_workspace_folder() {
        let body = BollardRuntime::to_create_body(&container_config(Some("/srv/app/packages/api")));

        assert_eq!(body.working_dir.as_deref(), Some("/srv/app/packages/api"));
        assert_eq!(
            body.host_config
                .and_then(|h| h.binds)
                .and_then(|b| b.first().cloned()),
            Some("/host/monorepo:/srv/app".to_string()),
            "the source tree is still bound at the workspaceMount target"
        );
    }

    /// Without a resolved folder the field stays unset, so the daemon keeps
    /// using the image's own `WorkingDir`.
    #[test]
    fn create_body_leaves_working_dir_unset_without_a_workspace_folder() {
        let body = BollardRuntime::to_create_body(&container_config(None));
        assert_eq!(body.working_dir, None);
    }

    /// A feature entrypoint chain goes to the daemon as exec-form Entrypoint
    /// while the keep-alive stays in Cmd: spec entrypoints are `exec "$@"`
    /// wrappers, so the final wrapper execs `sleep infinity` and the container
    /// stays up instead of exiting when the entrypoint returns.
    #[test]
    fn create_body_sets_entrypoint_chain_and_keeps_the_keepalive_cmd() {
        let mut cfg = container_config(None);
        cfg.entrypoint = Some(vec![
            "/usr/local/share/docker-init.sh".to_string(),
            "/usr/local/share/ssh-init.sh".to_string(),
        ]);

        let body = BollardRuntime::to_create_body(&cfg);

        assert_eq!(
            body.entrypoint.as_deref(),
            Some(
                [
                    "/usr/local/share/docker-init.sh".to_string(),
                    "/usr/local/share/ssh-init.sh".to_string()
                ]
                .as_slice()
            )
        );
        assert_eq!(
            body.cmd,
            Some(vec!["sleep".to_string(), "infinity".to_string()]),
            "the keep-alive must survive as CMD alongside an entrypoint"
        );
    }

    /// Without an entrypoint the keep-alive is still the command and no
    /// Entrypoint override is sent, so the image's own entrypoint applies.
    #[test]
    fn create_body_without_entrypoint_keeps_only_the_keepalive_cmd() {
        let body = BollardRuntime::to_create_body(&container_config(None));

        assert_eq!(body.entrypoint, None);
        assert_eq!(
            body.cmd,
            Some(vec!["sleep".to_string(), "infinity".to_string()])
        );
    }

    /// The env map `dev up` assembles — `containerEnv`/`remoteEnv` plus the
    /// `runArgs` environment inputs (env-file/`--env`/`-e`) — must reach the
    /// bollard create request as `KEY=VALUE` strings. This is create-body
    /// coverage, not a live-daemon integration test.
    #[test]
    fn create_body_carries_env_entries_as_key_value_strings() {
        let mut cfg = container_config(None);
        cfg.env.insert("FROM_FILE".to_string(), "true".to_string());
        cfg.env.insert("FROM_FLAG".to_string(), "yes".to_string());
        cfg.env.insert("EMPTY".to_string(), String::new());

        let body = BollardRuntime::to_create_body(&cfg);
        let env = body.env.expect("env should be set on the create body");

        assert!(
            env.iter().any(|e| e == "FROM_FILE=true"),
            "env-file entry must reach the daemon body, got {env:?}"
        );
        assert!(
            env.iter().any(|e| e == "FROM_FLAG=yes"),
            "--env flag entry must reach the daemon body, got {env:?}"
        );
        assert!(
            env.iter().any(|e| e == "EMPTY="),
            "empty-valued env entry must reach the daemon body, got {env:?}"
        );
    }

    /// Runtime-option runArgs are translated into existing `ContainerConfig`
    /// fields and then into the bollard HostConfig. This pins the shared
    /// Docker/Podman create-body conversion seam without claiming daemon-level
    /// execution.
    #[test]
    fn create_body_carries_runtime_option_fields() {
        let mut cfg = container_config(None);
        cfg.cap_add = vec!["SYS_PTRACE".to_string(), "NET_ADMIN".to_string()];
        cfg.security_opt = vec![
            "seccomp=unconfined".to_string(),
            "label=disable".to_string(),
        ];
        cfg.privileged = true;
        cfg.init = true;
        cfg.userns_mode = Some("keep-id".to_string());

        let body = BollardRuntime::to_create_body(&cfg);
        let host = body.host_config.expect("host config should be set");

        assert_eq!(
            host.cap_add,
            Some(vec!["SYS_PTRACE".to_string(), "NET_ADMIN".to_string()])
        );
        assert_eq!(
            host.security_opt,
            Some(vec![
                "seccomp=unconfined".to_string(),
                "label=disable".to_string()
            ])
        );
        assert_eq!(host.privileged, Some(true));
        assert_eq!(host.init, Some(true));
        assert_eq!(host.userns_mode.as_deref(), Some("keep-id"));
    }

    #[test]
    fn create_body_carries_memory_limits_only_when_set() {
        let unset = BollardRuntime::to_create_body(&container_config(None))
            .host_config
            .expect("host config should be set");
        assert_eq!(unset.memory, None);
        assert_eq!(unset.memory_swap, None);

        let mut cfg = container_config(None);
        cfg.memory = Some(16 * 1024 * 1024 * 1024);
        cfg.memory_swap = Some(-1);
        let host = BollardRuntime::to_create_body(&cfg)
            .host_config
            .expect("host config should be set");
        assert_eq!(host.memory, Some(16 * 1024 * 1024 * 1024));
        assert_eq!(host.memory_swap, Some(-1));
    }

    #[test]
    fn create_body_carries_nano_cpus_only_when_set() {
        let unset = BollardRuntime::to_create_body(&container_config(None))
            .host_config
            .expect("host config should be set");
        assert_eq!(unset.nano_cpus, None);

        let mut cfg = container_config(None);
        cfg.cpus = Some(1_500_000_000);
        let host = BollardRuntime::to_create_body(&cfg)
            .host_config
            .expect("host config should be set");
        assert_eq!(host.nano_cpus, Some(1_500_000_000));
    }

    /// A `Vec` field is `None` when empty, never `Some(vec![])` — Docker
    /// treats a present-but-empty `ExtraHosts` key differently from an
    /// absent one, the same convention `cap_add` and `security_opt` follow.
    #[test]
    fn extra_hosts_reach_the_create_body_only_when_set() {
        let mut cfg = container_config(None);
        cfg.extra_hosts = vec!["host.docker.internal:host-gateway".to_string()];

        let body = BollardRuntime::to_create_body(&cfg);
        let host = body.host_config.expect("host config should be set");
        assert_eq!(
            host.extra_hosts,
            Some(vec!["host.docker.internal:host-gateway".to_string()])
        );

        let body = BollardRuntime::to_create_body(&container_config(None));
        let host = body.host_config.expect("host config should be set");
        assert_eq!(host.extra_hosts, None);
    }

    /// Reused containers can carry an older or image-provided `WorkingDir`.
    /// Workspace-scoped execs must therefore name the resolved folder
    /// explicitly instead of inheriting whatever the stale container has.
    #[test]
    fn exec_options_can_override_a_reused_containers_working_dir() {
        let opts = BollardRuntime::create_exec_options(
            &["cargo".to_string(), "test".to_string()],
            Some("vscode"),
            Some("/srv/app/packages/api"),
            &[],
            ExecStreams {
                attach_stdin: false,
                attach_stdout: true,
                attach_stderr: true,
                tty: false,
            },
        );

        assert_eq!(opts.working_dir.as_deref(), Some("/srv/app/packages/api"));
        assert_eq!(opts.user.as_deref(), Some("vscode"));
        assert_eq!(
            opts.cmd,
            Some(vec!["cargo".to_string(), "test".to_string()])
        );
    }

    fn server_error(message: &str) -> DevError {
        DevError::Bollard(bollard::errors::Error::DockerResponseServerError {
            status_code: 404,
            message: message.to_string(),
        })
    }

    /// Only an error the docker server answered with, and that the server
    /// attributed to the executable, reads as "the image has no such
    /// executable". Everything else is the runtime failing to run anything,
    /// and the readiness gate treats a missing command as tolerable — so
    /// misreading one of those announces readiness for a container nothing can
    /// reach.
    #[test]
    fn only_a_server_side_refusal_reads_as_a_missing_command() {
        assert!(reports_missing_command(&server_error(
            "OCI runtime exec failed: exec: \"sh\": executable file not found in $PATH"
        )));
        // An absolute argv[0] the image does not have is reported as ENOENT
        // instead, but still inside the clause naming the executable.
        assert!(reports_missing_command(&server_error(
            "OCI runtime exec failed: exec failed: unable to start container process: \
             exec: \"/opt/bin/sh\": stat /opt/bin/sh: no such file or directory: unknown"
        )));

        // A bare ENOENT from a restarted daemon or a moved socket carries the
        // same words, and `DevError::Io` is transparent so it stringifies to
        // exactly them — but nothing ran, so it must stay fatal.
        assert!(!reports_missing_command(&DevError::Io(
            std::io::Error::from(std::io::ErrorKind::NotFound)
        )));
        assert!(!reports_missing_command(&DevError::Runtime(
            "No such file or directory (os error 2)".to_string()
        )));
        assert!(!reports_missing_command(&server_error(
            "no such file or directory"
        )));
        // The same ENOENT from the start step, about the working directory
        // this runtime now sets from `workspaceFolder` rather than about the
        // command. Nothing ran, so readiness must fail rather than warn.
        assert!(!reports_missing_command(&server_error(
            "OCI runtime exec failed: exec failed: unable to start container process: \
             error setting cwd to \"/srv/app/packages/api\": no such file or directory: unknown"
        )));
        assert!(!reports_missing_command(&server_error(
            "OCI runtime exec failed: exec failed: unable to start container process: \
             open /dev/pts/0: no such file or directory: unknown"
        )));
        assert!(!reports_missing_command(&server_error(
            "container is not running"
        )));
    }

    /// `detect_runtime` only ever hands out `DockerRuntime`, so a classifier
    /// the wrapper forgets to forward is a classifier that never runs: the
    /// trait's default answers `false` and `dev up` fails on a shell-less
    /// image instead of tolerating it. Asked through `dyn ContainerRuntime` so
    /// the wrapper's own table is what answers.
    #[test]
    fn the_docker_wrapper_forwards_the_missing_command_classifier() {
        // A path rather than a live daemon: bollard only checks that the socket
        // is there, and nothing here sends a request over it.
        let socket = tempfile::NamedTempFile::new().expect("stand-in socket");
        let runtime = DockerRuntime(
            BollardRuntime::connect_to_socket(&socket.path().to_string_lossy())
                .expect("building a docker client must not need a daemon"),
        );
        let runtime: &dyn ContainerRuntime = &runtime;

        assert!(runtime.exec_reports_missing_command(&server_error(
            "OCI runtime exec failed: exec: \"sh\": executable file not found in $PATH"
        )));
        assert!(!runtime.exec_reports_missing_command(&server_error("container is not running")));
    }

    /// The interactive session's streams can close before docker has recorded
    /// the process's exit — a redirected stdin reaching EOF ends the session
    /// while the shell is still running — so neither state may be read as a
    /// success `dev shell` would then exit with.
    #[test]
    fn an_exec_status_is_only_final_once_the_process_has_stopped() {
        assert_eq!(recorded_exit_code(Some(false), Some(7)), Some(7));
        assert_eq!(recorded_exit_code(Some(false), Some(0)), Some(0));
        assert_eq!(recorded_exit_code(None, Some(3)), Some(3));

        assert_eq!(
            recorded_exit_code(Some(true), None),
            None,
            "a running exec has not reported a status yet"
        );
        assert_eq!(
            recorded_exit_code(Some(true), Some(0)),
            None,
            "a running exec's zero is a placeholder, not its status"
        );
        assert_eq!(
            recorded_exit_code(Some(false), None),
            None,
            "a stopped exec whose code is not recorded yet is not a success"
        );
    }

    #[test]
    fn exec_options_carry_the_env_assignments_in_order() {
        let streams = ExecStreams {
            attach_stdin: false,
            attach_stdout: true,
            attach_stderr: true,
            tty: false,
        };
        let env = ["A=1".to_string(), "B=2".to_string()];

        let options =
            BollardRuntime::create_exec_options(&["bash".to_string()], None, None, &env, streams);

        assert_eq!(
            options.env,
            Some(vec!["A=1".to_string(), "B=2".to_string()])
        );

        let options =
            BollardRuntime::create_exec_options(&["bash".to_string()], None, None, &[], streams);

        assert_eq!(
            options.env, None,
            "an exec with no extra env sends the same body as before"
        );
    }

    /// `terminal_size()` and `SessionPeer::resize` are `(cols, rows)` while bollard's
    /// `ResizeExecOptions` is `height`/`width`, and a daemon accepts a swapped pair
    /// silently — every TUI would just wrap at the wrong column. Pins rows as height
    /// and columns as width on the wire.
    #[tokio::test]
    async fn the_bollard_peer_sends_rows_as_height_and_columns_as_width() {
        use crate::runtime::fake_daemon::read_http_request;
        use tokio::io::AsyncWriteExt;
        use tokio::net::UnixListener;

        let dir = tempfile::TempDir::new().unwrap();
        let socket_path = dir.path().join("docker.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_http_request(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            request
        });

        let runtime = BollardRuntime::connect_to_socket(&socket_path.to_string_lossy())
            .expect("building a docker client must not need a daemon");
        let peer = DockerSessionPeer {
            bollard: &runtime,
            container: "container-1".to_string(),
            exec_id: "exec-1".to_string(),
            user: None,
        };

        (&peer as &dyn SessionPeer).resize(80, 24).await;

        let request = server.await.unwrap();
        assert!(
            request.starts_with("POST /exec/exec-1/resize?"),
            "resize must post to the named exec's resize endpoint, got: {request}"
        );
        assert!(
            request.contains("h=24"),
            "rows must travel as the query's height, got: {request}"
        );
        assert!(
            request.contains("w=80"),
            "columns must travel as the query's width, got: {request}"
        );
    }

    /// `(operating_system, name, socket_path, expected)`. Covers Desktop and
    /// OrbStack matching case-insensitively, both shapes Colima names its
    /// guest (`"colima"` and a profile suffix) against an `operating_system`
    /// that reads as plain Ubuntu on its own — proving the `name` rule
    /// outranks the Ubuntu guest text rather than falling through to Engine —
    /// and a daemon that names nothing recognizable, which is `Engine` only
    /// where the daemon can share the host kernel. The two gated rows carry
    /// that split. On macOS an unrecognized daemon falls through to the
    /// socket path, which names Colima from a `.colima` component and gives
    /// up as `None` on a path shared by every flavor. On any other kernel
    /// both stop at the `Engine` catch-all and the path is never read.
    #[test]
    fn the_daemon_names_its_own_flavor() {
        let mut cases = vec![
            // (operating_system, name, socket_path, expected)
            (
                "Docker Desktop 4.31.0 (144996)",
                "docker-desktop",
                "/var/run/docker.sock",
                Some(DockerFlavor::DockerDesktop),
            ),
            (
                "docker desktop",
                "some-host",
                "/var/run/docker.sock",
                Some(DockerFlavor::DockerDesktop),
            ),
            (
                "OrbStack",
                "orbstack",
                "/var/run/docker.sock",
                Some(DockerFlavor::OrbStack),
            ),
            (
                "Ubuntu 22.04.4 LTS",
                "colima",
                "/var/run/docker.sock",
                Some(DockerFlavor::Colima),
            ),
            (
                "Ubuntu 22.04.4 LTS",
                "colima-work",
                "/var/run/docker.sock",
                Some(DockerFlavor::Colima),
            ),
        ];
        #[cfg(target_os = "macos")]
        cases.extend([
            (
                "Ubuntu 24.04.1 LTS",
                "some-box",
                "/Users/mo/.colima/work/docker.sock",
                Some(DockerFlavor::Colima),
            ),
            (
                "Ubuntu 24.04.1 LTS",
                "some-linux-box",
                "/var/run/docker.sock",
                None,
            ),
        ]);
        #[cfg(not(target_os = "macos"))]
        cases.extend([
            (
                "Ubuntu 24.04.1 LTS",
                "some-box",
                "/Users/mo/.colima/work/docker.sock",
                Some(DockerFlavor::Engine),
            ),
            (
                "Ubuntu 24.04.1 LTS",
                "some-linux-box",
                "/var/run/docker.sock",
                Some(DockerFlavor::Engine),
            ),
        ]);

        for (operating_system, name, socket_path, expected) in cases {
            let info = SystemInfo {
                operating_system: Some(operating_system.to_string()),
                name: Some(name.to_string()),
                ..Default::default()
            };
            assert_eq!(
                detect_flavor(Some(&info), socket_path),
                expected,
                "operating_system={operating_system:?} name={name:?} socket_path={socket_path}"
            );
        }
    }

    /// With no answer from the daemon, only the socket path is left, and it
    /// decides only when it names a flavor. `/var/run/docker.sock` and
    /// friends are any flavor at all, and guessing `Engine` there would put
    /// `--add-host host.docker.internal:host-gateway` on a symlinked Docker
    /// Desktop.
    #[test]
    fn a_silent_daemon_is_identified_only_by_a_flavor_specific_socket() {
        let cases = [
            // (socket_path, expected)
            (
                "/Users/mo/.docker/run/docker.sock",
                Some(DockerFlavor::DockerDesktop),
            ),
            (
                "/Users/mo/.orbstack/run/docker.sock",
                Some(DockerFlavor::OrbStack),
            ),
            (
                "/Users/mo/.colima/default/docker.sock",
                Some(DockerFlavor::Colima),
            ),
            ("/var/run/docker.sock", None),
            ("/run/user/501/docker.sock", None),
            ("/tmp/pinned.sock", None),
        ];
        for (socket_path, expected) in cases {
            assert_eq!(
                detect_flavor(None, socket_path),
                expected,
                "socket_path={socket_path}"
            );
        }
    }

    /// `detect_runtime` only ever hands the caller a `DockerRuntime`, so its
    /// `host_access()` forward is what every Docker flavor actually reaches
    /// through. `runtime_name()` must stay "docker" even once a flavor is
    /// known — a flavor leaking into it would move
    /// `~/.dev/docker/devcontainer.json` and `compose_cmd` under every user.
    #[test]
    fn every_docker_flavor_keeps_the_docker_runtime_name() {
        let flavors = [
            DockerFlavor::DockerDesktop,
            DockerFlavor::OrbStack,
            DockerFlavor::Colima,
            DockerFlavor::Engine,
        ];
        for flavor in flavors {
            // A path rather than a live daemon: bollard only checks that the
            // socket is there, and nothing here sends a request over it.
            let socket = tempfile::NamedTempFile::new().expect("stand-in socket");
            let runtime = DockerRuntime(
                BollardRuntime::connect_to_socket(&socket.path().to_string_lossy())
                    .expect("building a docker client must not need a daemon"),
            );
            runtime
                .0
                .detected
                .set(DetectedDaemon {
                    access: HostAccess::for_flavor(flavor),
                    version: None,
                })
                .expect("the cache is empty right after connect");
            let runtime: &dyn ContainerRuntime = &runtime;

            assert_eq!(runtime.runtime_name(), "docker", "flavor={flavor}");
            assert_eq!(
                runtime.host_access().flavor,
                Some(flavor),
                "flavor={flavor}"
            );
        }
    }

    // ---- piped exec ----

    use crate::runtime::fake_daemon::{ExecScript, ScriptedExecDaemon, run_captured_piped};

    type Stdin = Box<dyn tokio::io::AsyncRead + Send + Unpin>;

    async fn run_piped(
        runtime: &dyn ContainerRuntime,
        user: Option<&str>,
        workdir: Option<&str>,
        stdin: Option<Stdin>,
    ) -> (Result<i32, DevError>, Vec<u8>, Vec<u8>) {
        let cmd = vec!["sshd".to_string(), "-i".to_string()];
        run_captured_piped(std::time::Duration::from_secs(20), stdin, |stdio| {
            runtime.exec_piped("c1", &cmd, user, workdir, &[], stdio)
        })
        .await
    }

    #[tokio::test]
    async fn a_piped_exec_refused_at_create_never_started() {
        let daemon = ScriptedExecDaemon::start(ExecScript {
            refuse_create: Some("container c1 is not running"),
            ..ExecScript::default()
        });
        let runtime = docker_over(&daemon);

        let (result, _, _) = run_piped(&runtime, None, None, None).await;

        let err = result.expect_err("the create was refused");
        assert!(err.never_started(), "{err:?}");
    }

    #[tokio::test]
    async fn a_piped_exec_refused_at_start_never_started_and_still_names_a_missing_command() {
        let daemon = ScriptedExecDaemon::start(ExecScript {
            refuse_start: Some(
                r#"OCI runtime exec failed: exec failed: unable to start container process: exec: "/bin/sh": stat /bin/sh: no such file or directory"#,
            ),
            ..ExecScript::default()
        });
        let runtime = docker_over(&daemon);

        let (result, _, _) = run_piped(&runtime, None, None, None).await;

        let err = result.expect_err("the start was refused");
        assert!(err.never_started(), "{err:?}");
        assert!(runtime.exec_reports_missing_command(&err), "{err:?}");
    }

    fn docker_over(daemon: &ScriptedExecDaemon) -> DockerRuntime {
        DockerRuntime(
            BollardRuntime::connect_to_socket(&daemon.socket())
                .expect("building a docker client must not need a daemon"),
        )
    }

    fn stop_poll_schedule(poll: StopPoll) -> Vec<u64> {
        std::iter::successors(Some(STOP_POLL_FIRST), |d| Some(poll.next(*d)))
            .take(7)
            .map(|d| d.as_millis() as u64)
            .collect()
    }

    #[test]
    fn the_piped_stop_poll_backs_off_to_a_one_second_cap() {
        assert_eq!(
            stop_poll_schedule(PIPED_STOP_POLL),
            [100, 200, 400, 800, 1000, 1000, 1000]
        );
    }

    #[test]
    fn the_interactive_stop_poll_stays_at_100ms() {
        assert_eq!(stop_poll_schedule(INTERACTIVE_STOP_POLL), [100; 7]);
    }

    #[test]
    fn the_exit_status_poll_starts_at_5ms_and_backs_off_to_50ms() {
        let schedule: Vec<u64> = status_poll_delays()
            .take(7)
            .map(|d| d.as_millis() as u64)
            .collect();
        assert_eq!(schedule, [5, 10, 20, 40, 50, 50, 50]);
    }

    #[tokio::test]
    async fn exec_output_keeps_stderr_off_stdout() {
        use bollard::container::LogOutput;
        use bytes::Bytes;

        let frames = [
            LogOutput::StdOut {
                message: Bytes::from_static(b"a"),
            },
            LogOutput::StdErr {
                message: Bytes::from_static(b"E1"),
            },
            LogOutput::StdOut {
                message: Bytes::from_static(b"b"),
            },
            LogOutput::Console {
                message: Bytes::from_static(b"c"),
            },
            LogOutput::StdIn {
                message: Bytes::from_static(b"x"),
            },
        ];
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());

        demux_exec_output(
            futures_util::stream::iter(frames.into_iter().map(Ok)),
            &mut stdout,
            &mut stderr,
        )
        .await
        .unwrap();

        assert_eq!(stdout, b"abc");
        assert_eq!(stderr, b"E1");
    }

    #[tokio::test]
    async fn a_piped_exec_relays_each_stream_and_reports_the_exit_code() {
        let daemon = ScriptedExecDaemon::start(ExecScript {
            read_stdin_to_eof: true,
            stdout: b"pong".to_vec(),
            stderr: b"warn".to_vec(),
            exit_code: 3,
            ..ExecScript::default()
        });
        let runtime = docker_over(&daemon);

        let (result, stdout, stderr) =
            run_piped(&runtime, Some("vscode"), None, Some(Box::new(&b"ping"[..]))).await;

        let body = daemon.create_body();
        assert_eq!(body["User"], "vscode");
        assert!(body["WorkingDir"].is_null());
        assert_eq!(body["AttachStdin"], true);
        assert_eq!(body["AttachStdout"], true);
        assert_eq!(body["AttachStderr"], true);
        assert_eq!(body["Tty"], false);
        assert_eq!(body["Cmd"], serde_json::json!(["sshd", "-i"]));
        assert_eq!(daemon.stdin_received(), b"ping");
        assert!(daemon.stdin_reached_eof());
        assert_eq!(stdout, b"pong");
        assert_eq!(stderr, b"warn");
        assert_eq!(result.unwrap(), 3);
    }

    /// Docker cannot stop a run, so it lets go of an unrecorded one at once,
    /// and exec's stop request finds nobody to wait on.
    #[tokio::test]
    async fn a_piped_exec_lets_go_of_an_unrecorded_run_at_once() {
        let daemon = ScriptedExecDaemon::start(ExecScript {
            never_exits: true,
            ..ExecScript::default()
        });
        let runtime = docker_over(&daemon);
        let (control, run) = crate::runtime::stop::unrecorded_run();
        let stdio = PipedStdio {
            stdin: None,
            stdout: Box::new(tokio::io::sink()),
            stderr: Box::new(tokio::io::sink()),
            unrecorded: Some(run),
        };
        let cmd = vec!["sleep".to_string()];
        let mut exec = runtime.exec_piped("c1", &cmd, None, None, &[], stdio);

        assert!(futures_util::poll!(&mut exec).is_pending());
        assert!(!control.request_stop(libc::SIGTERM));
    }

    /// `dev exec -- yes | head -1`: the reader going away ends the exec at
    /// once, as the error `dev exec` ends on as SIGPIPE would, even though the
    /// process itself would run forever.
    #[tokio::test]
    async fn a_piped_exec_whose_reader_went_away_ends_without_waiting_for_the_exit() {
        let daemon = ScriptedExecDaemon::start(ExecScript {
            stdout: b"y\n".to_vec(),
            never_exits: true,
            ..ExecScript::default()
        });
        let runtime = docker_over(&daemon);
        let (stdout, reader) = crate::runtime::fake_daemon::capture();
        drop(reader);
        let stdio = PipedStdio {
            stdin: None,
            stdout,
            stderr: Box::new(tokio::io::sink()),
            unrecorded: None,
        };
        let cmd = vec!["yes".to_string()];

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            runtime.exec_piped("c1", &cmd, None, None, &[], stdio),
        )
        .await
        .expect("a piped exec must finish instead of hanging");

        assert!(
            matches!(&result, Err(DevError::HostOutputClosed(_))),
            "{result:?}"
        );
    }

    /// A host stderr nobody reads is not a reason to end the command: its
    /// output is dropped and the status still reported.
    #[tokio::test]
    async fn a_piped_exec_whose_stderr_reader_went_away_still_reports_the_exit_code() {
        let daemon = ScriptedExecDaemon::start(ExecScript {
            stdout: b"out".to_vec(),
            stderr: b"err".to_vec(),
            exit_code: 3,
            ..ExecScript::default()
        });
        let runtime = docker_over(&daemon);
        let (stdout, stdout_seen) = crate::runtime::fake_daemon::capture();
        let (stderr, stderr_reader) = crate::runtime::fake_daemon::capture();
        drop(stderr_reader);
        let stdio = PipedStdio {
            stdin: None,
            stdout,
            stderr,
            unrecorded: None,
        };
        let cmd = vec!["sh".to_string()];

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            runtime.exec_piped("c1", &cmd, None, None, &[], stdio),
        )
        .await
        .expect("a piped exec must finish instead of hanging");

        assert_eq!(result.unwrap(), 3);
        assert_eq!(
            crate::runtime::fake_daemon::read_captured(stdout_seen).await,
            b"out"
        );
    }

    #[tokio::test]
    async fn a_piped_exec_runs_in_the_requested_working_directory() {
        let daemon = ScriptedExecDaemon::start(ExecScript::default());
        let runtime = docker_over(&daemon);

        let (result, _, _) = run_piped(&runtime, None, Some("/workspaces/demo"), None).await;

        result.unwrap();
        assert_eq!(daemon.create_body()["WorkingDir"], "/workspaces/demo");
    }

    /// Without stdin the exec attaches none, so the process reads EOF at once
    /// and no pump runs.
    #[tokio::test]
    async fn a_piped_exec_without_stdin_attaches_none() {
        let daemon = ScriptedExecDaemon::start(ExecScript {
            stdout: b"done".to_vec(),
            ..ExecScript::default()
        });
        let runtime = docker_over(&daemon);

        let (result, stdout, _) = run_piped(&runtime, None, None, None).await;

        assert_eq!(daemon.create_body()["AttachStdin"], false);
        assert_eq!(daemon.create_body()["AttachStdout"], true);
        assert_eq!(stdout, b"done");
        assert_eq!(result.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_piped_exec_does_not_wait_for_the_callers_stdin() {
        let daemon = ScriptedExecDaemon::start(ExecScript {
            stdout: b"done".to_vec(),
            exit_code: 7,
            ..ExecScript::default()
        });
        let runtime = docker_over(&daemon);
        let (never_ends, _held_open) = tokio::io::duplex(64);

        let (result, stdout, _) = run_piped(&runtime, None, None, Some(Box::new(never_ends))).await;

        assert_eq!(stdout, b"done");
        assert_eq!(result.unwrap(), 7);
    }

    #[tokio::test]
    async fn a_piped_exec_ends_when_the_process_stops_but_the_stream_stays_open() {
        let daemon = ScriptedExecDaemon::start(ExecScript {
            stdout: b"early".to_vec(),
            hold_open: true,
            tail_after_stopped: Some(b"tail".to_vec()),
            ..ExecScript::default()
        });
        let runtime = docker_over(&daemon);
        let (never_ends, _held_open) = tokio::io::duplex(64);

        let (result, stdout, _) = run_piped(&runtime, None, None, Some(Box::new(never_ends))).await;

        assert_eq!(result.unwrap(), 0);
        assert!(
            String::from_utf8_lossy(&stdout).contains("tail"),
            "output written after the stop was seen must still be relayed, got {stdout:?}"
        );
    }

    #[tokio::test]
    async fn container_env_reads_the_create_time_env() {
        let with_env = ScriptedExecDaemon::start(ExecScript {
            container_body: r#"{"Id":"c1","Config":{"Env":["B=2","A=1"]}}"#.to_string(),
            ..ExecScript::default()
        });
        let without_env = ScriptedExecDaemon::start(ExecScript {
            container_body: r#"{"Id":"c1","Config":{}}"#.to_string(),
            ..ExecScript::default()
        });

        let env = docker_over(&with_env).container_env("c1").await.unwrap();
        let empty = docker_over(&without_env).container_env("c1").await.unwrap();

        assert_eq!(env, vec!["B=2", "A=1"]);
        assert!(empty.is_empty());
    }

    /// Live checks for what the scripted daemon cannot show: how a real
    /// daemon ends an exec with stdin attached. Run once against docker's
    /// socket and once against podman's.
    #[tokio::test]
    #[ignore = "requires a live docker-API daemon"]
    async fn live_piped_exec_against_a_running_container() {
        let socket = std::env::var("DEV_LIVE_SOCKET").expect("DEV_LIVE_SOCKET must be set");
        let container =
            std::env::var("DEV_LIVE_CONTAINER").expect("DEV_LIVE_CONTAINER must be set");
        let runtime = DockerRuntime::connect_to_socket(&socket).unwrap();
        let sh = |script: &str| vec!["sh".to_string(), "-c".to_string(), script.to_string()];
        let run = |cmd: Vec<String>, stdin: Stdin| {
            let runtime = &runtime;
            let container = container.clone();
            async move {
                run_captured_piped(std::time::Duration::from_secs(10), Some(stdin), |stdio| {
                    runtime.exec_piped(&container, &cmd, None, None, &[], stdio)
                })
                .await
            }
        };

        let (code, out, err) = run(sh("cat; echo err >&2; exit 3"), Box::new(&b"hi"[..])).await;
        assert_eq!(
            (out, err, code.unwrap()),
            (b"hi".to_vec(), b"err\n".to_vec(), 3)
        );

        let (never_ends, _held_open) = tokio::io::duplex(64);
        let (code, out, _) = run(sh("echo done"), Box::new(never_ends)).await;
        assert_eq!((out, code.unwrap()), (b"done\n".to_vec(), 0));

        let env = runtime.container_env(&container).await.unwrap();
        assert!(env.iter().any(|entry| entry.starts_with("PATH=")));
    }
}
