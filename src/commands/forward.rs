use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

use crate::runtime::{ContainerRuntime, ContainerState, detect_runtime};
use crate::util::naming::workspace_hash;
use crate::util::paths::{DevHome, dev_home};
use crate::util::process::{is_process_alive, kill_and_wait};
use crate::util::workspace_labels;

// CLI entry point: arity mirrors the `dev forward` flag surface.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    workspace: &Path,
    runtime_override: Option<&str>,
    port_spec: &str,
    custom_name: Option<&str>,
    keepalive: Option<&str>,
    daemon: bool,
    stop: bool,
    list: bool,
) -> anyhow::Result<()> {
    if list {
        return list_forwarders(workspace);
    }

    let (host_port, container_port) = parse_port_spec(port_spec)?;

    if stop {
        return stop_forwarder(workspace, host_port);
    }

    if daemon {
        return daemonize(workspace, host_port);
    }

    // Persist custom name so it survives across register_site rebuilds
    if let Some(name) = custom_name {
        save_custom_name(workspace, host_port, name)?;
    }
    if let Some(k) = keepalive {
        save_keepalive(workspace, host_port, k)?;
    }

    run_forwarder(workspace, runtime_override, host_port, container_port).await
}

fn parse_port_spec(spec: &str) -> anyhow::Result<(u16, u16)> {
    if let Some((host, container)) = spec.split_once(':') {
        let h: u16 = host
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid host port: {host}"))?;
        let c: u16 = container
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid container port: {container}"))?;
        Ok((h, c))
    } else {
        let p: u16 = spec
            .parse()
            .map_err(|_| anyhow::anyhow!("Invalid port: {spec}"))?;
        Ok((p, p))
    }
}

// --- PID file helpers ---

fn forward_dir() -> PathBuf {
    dev_home().join("forward")
}

fn pid_file_path(workspace: &Path, host_port: u16) -> std::path::PathBuf {
    forward_dir().join(format!("{}-{}.pid", workspace_hash(workspace), host_port))
}

fn read_pid_file(path: &Path) -> anyhow::Result<u32> {
    let contents = std::fs::read_to_string(path)?;
    let pid: u32 = contents.trim().parse()?;
    Ok(pid)
}

fn name_file_path(workspace: &Path, host_port: u16) -> std::path::PathBuf {
    forward_dir().join(format!("{}-{}.name", workspace_hash(workspace), host_port))
}

fn save_custom_name(workspace: &Path, host_port: u16, name: &str) -> anyhow::Result<()> {
    std::fs::create_dir_all(forward_dir())?;
    std::fs::write(name_file_path(workspace, host_port), name)?;
    Ok(())
}

fn load_custom_name(workspace: &Path, host_port: u16) -> Option<String> {
    std::fs::read_to_string(name_file_path(workspace, host_port))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn remove_custom_name(workspace: &Path, host_port: u16) {
    let _ = std::fs::remove_file(name_file_path(workspace, host_port));
}

fn keepalive_file_path(workspace: &Path, host_port: u16) -> std::path::PathBuf {
    forward_dir().join(format!(
        "{}-{}.keepalive",
        workspace_hash(workspace),
        host_port
    ))
}

fn save_keepalive(workspace: &Path, host_port: u16, value: &str) -> anyhow::Result<()> {
    std::fs::create_dir_all(forward_dir())?;
    std::fs::write(keepalive_file_path(workspace, host_port), value)?;
    Ok(())
}

fn load_keepalive(workspace: &Path, host_port: u16) -> Option<String> {
    std::fs::read_to_string(keepalive_file_path(workspace, host_port))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn remove_keepalive(workspace: &Path, host_port: u16) {
    let _ = std::fs::remove_file(keepalive_file_path(workspace, host_port));
}

/// A `dev forward -d` daemon whose pid is still alive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LiveForwarder {
    pub host_port: u16,
    pub pid: u32,
}

/// This workspace's forwarder pid files in `dir`, as (host port, path).
/// A missing directory means no forwarder was ever started.
fn pid_files_in(dir: &Path, workspace: &Path) -> std::io::Result<Vec<(u16, PathBuf)>> {
    let dir_entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let prefix = format!("{}-", workspace_hash(workspace));
    let mut files = Vec::new();
    for entry in dir_entries {
        let entry = entry?;
        let name = entry.file_name();
        let port = name
            .to_str()
            .and_then(|name| name.strip_prefix(&prefix))
            .and_then(|rest| rest.strip_suffix(".pid"))
            .and_then(|port| port.parse::<u16>().ok());
        if let Some(port) = port {
            files.push((port, entry.path()));
        }
    }
    files.sort_by_key(|(port, _)| *port);
    Ok(files)
}

fn live_forwarders_at(dir: &Path, workspace: &Path) -> std::io::Result<Vec<LiveForwarder>> {
    Ok(pid_files_in(dir, workspace)?
        .into_iter()
        .filter_map(|(host_port, path)| {
            let pid = read_pid_file(&path).ok()?;
            is_process_alive(pid).then_some(LiveForwarder { host_port, pid })
        })
        .collect())
}

/// This workspace's running forwarders, sorted by host port.
pub(crate) fn live_forwarders_in(
    home: &DevHome,
    workspace: &Path,
) -> std::io::Result<Vec<LiveForwarder>> {
    live_forwarders_at(&home.forward_dir(), workspace)
}

/// Collect active port entries (with custom names) for this workspace.
pub(crate) fn active_entries_for_workspace(workspace: &Path) -> Vec<crate::caddy::PortEntry> {
    live_forwarders_at(&forward_dir(), workspace)
        .unwrap_or_default()
        .into_iter()
        .map(|forwarder| crate::caddy::PortEntry {
            port: forwarder.host_port,
            custom_name: load_custom_name(workspace, forwarder.host_port),
            keepalive: load_keepalive(workspace, forwarder.host_port),
        })
        .collect()
}

// --- Modes ---

fn list_forwarders(workspace: &Path) -> anyhow::Result<()> {
    let mut found = false;
    for (port, path) in pid_files_in(&forward_dir(), workspace)? {
        match read_pid_file(&path) {
            Ok(pid) if is_process_alive(pid) => {
                if !found {
                    eprintln!("Active forwarders:");
                    found = true;
                }
                eprintln!("  localhost:{port} (PID {pid})");
            }
            _ => {
                // Stale PID file — clean up
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    if !found {
        eprintln!("No active forwarders.");
    }
    Ok(())
}

fn stop_forwarder(workspace: &Path, host_port: u16) -> anyhow::Result<()> {
    let path = pid_file_path(workspace, host_port);
    let pid = read_pid_file(&path)
        .map_err(|_| anyhow::anyhow!("No forwarder running on port {host_port}"))?;

    if !is_process_alive(pid) {
        let _ = std::fs::remove_file(&path);
        anyhow::bail!("Forwarder on port {host_port} (PID {pid}) is no longer running");
    }

    kill_and_wait(pid);

    let _ = std::fs::remove_file(&path);
    remove_custom_name(workspace, host_port);
    remove_keepalive(workspace, host_port);
    eprintln!("Stopped forwarder on port {host_port} (PID {pid})");

    // Update Caddy config: regenerate with remaining active ports or remove entirely
    let remaining = active_entries_for_workspace(workspace);
    if remaining.is_empty() {
        if let Err(e) = crate::caddy::unregister_site(workspace) {
            eprintln!("Warning: Caddy cleanup failed: {e}");
        }
    } else if let Err(e) = crate::caddy::register_site(workspace, &remaining) {
        eprintln!("Warning: Caddy update failed: {e}");
    }

    Ok(())
}

fn daemonize(workspace: &Path, host_port: u16) -> anyhow::Result<()> {
    let pid_path = pid_file_path(workspace, host_port);

    // Check for existing forwarder
    if pid_path.is_file() {
        if let Ok(pid) = read_pid_file(&pid_path)
            && is_process_alive(pid)
        {
            anyhow::bail!(
                "Forwarder already running on port {host_port} (PID {pid}). \
                 Stop it with: dev forward {host_port} --stop"
            );
        }
        let _ = std::fs::remove_file(&pid_path);
    }

    // Re-exec ourselves without -d, with stdout/stderr/stdin redirected to null
    let exe = std::env::current_exe()?;
    let args: Vec<String> = std::env::args()
        .skip(1) // skip binary name
        .filter(|a| a != "-d" && a != "--daemon")
        .collect();

    std::fs::create_dir_all(forward_dir())?;

    let child = std::process::Command::new(exe)
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;

    let pid = child.id();
    std::fs::write(&pid_path, pid.to_string())?;
    eprintln!("Forwarding localhost:{host_port} in background (PID {pid})");
    eprintln!("Stop with: dev forward {host_port} --stop");
    Ok(())
}

async fn run_forwarder(
    workspace: &Path,
    runtime_override: Option<&str>,
    host_port: u16,
    container_port: u16,
) -> anyhow::Result<()> {
    let runtime = detect_runtime(runtime_override).await?;
    let labels = workspace_labels(workspace, None);
    let filters: Vec<String> = labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let containers = runtime.list_containers(&filters).await?;

    let container = containers
        .iter()
        .find(|c| c.state == ContainerState::Running)
        .ok_or_else(|| {
            anyhow::anyhow!("No running container found for this workspace. Run `dev up` first.")
        })?;

    let container_id = container.id.clone();

    // Verify netcat is available
    let nc_binary = find_netcat(runtime.as_ref(), &container_id).await?;

    let listener = TcpListener::bind(format!("127.0.0.1:{host_port}"))
        .await
        .map_err(|e| anyhow::anyhow!("Could not bind port {host_port}: {e}"))?;

    eprintln!("Forwarding 127.0.0.1:{host_port} -> container:{container_port}");

    let mut all_entries = active_entries_for_workspace(workspace);
    if !all_entries.iter().any(|e| e.port == host_port) {
        all_entries.push(crate::caddy::PortEntry {
            port: host_port,
            custom_name: load_custom_name(workspace, host_port),
            keepalive: load_keepalive(workspace, host_port),
        });
    }
    all_entries.sort_by_key(|e| e.port);
    if let Err(e) = crate::caddy::register_site(workspace, &all_entries) {
        eprintln!("Warning: Caddy setup failed: {e}");
    }

    eprintln!("Press Ctrl+C to stop.");

    let runtime: Arc<dyn ContainerRuntime> = Arc::from(runtime);

    // Resolved once: every connection records the same forwarder.
    let host = Arc::new(crate::session::host_identity().await);

    let accept_loop = async {
        loop {
            let (tcp_stream, peer) = listener.accept().await?;
            eprintln!("[forward] Connection from {peer}");

            let runtime = Arc::clone(&runtime);
            let container_id = container_id.clone();
            let nc_binary = nc_binary.clone();
            let host = Arc::clone(&host);

            tokio::spawn(async move {
                if let Err(e) = handle_connection(
                    tcp_stream,
                    runtime.as_ref(),
                    &container_id,
                    container_port,
                    &nc_binary,
                    &host,
                )
                .await
                {
                    eprintln!("[forward] Connection error: {e}");
                }
            });
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };

    tokio::select! {
        result = accept_loop => result?,
        _ = tokio::signal::ctrl_c() => {
            eprintln!("\nStopping port forward.");
            if let Err(e) = crate::caddy::unregister_site(workspace) {
                eprintln!("Warning: Caddy cleanup failed: {e}");
            }
        }
    }

    Ok(())
}

async fn find_netcat(runtime: &dyn ContainerRuntime, container_id: &str) -> anyhow::Result<String> {
    for name in &["nc", "ncat", "netcat"] {
        let result = runtime
            .exec(
                container_id,
                &["which".to_string(), name.to_string()],
                None,
                None,
                &[],
            )
            .await?;
        if result.exit_code == 0 {
            return Ok(name.to_string());
        }
    }
    anyhow::bail!(
        "netcat (nc) is not installed in the container.\n\
         Install it with: apt-get install -y netcat-openbsd"
    )
}

/// One connection's relay, recorded for the same reason a shell is.
///
/// A forwarder that dies leaves its netcats holding a stream nobody reads,
/// exactly as an abandoned shell does. Unlike a shell this never `exec`s away,
/// so it can clear its own record — which matters here, where a busy forward
/// would otherwise leave one file per connection behind. The relay's status is
/// kept across the cleanup so a failing netcat still reports as one.
fn relay_script(
    host: &crate::session::HostIdentity,
    nc_binary: &str,
    container_port: u16,
) -> String {
    crate::session::recorded_script(
        &format!("{nc_binary} 127.0.0.1 {container_port}"),
        crate::session::SessionKind::Forward,
        host,
    )
}

async fn handle_connection(
    tcp_stream: tokio::net::TcpStream,
    runtime: &dyn ContainerRuntime,
    container_id: &str,
    container_port: u16,
    nc_binary: &str,
    host: &crate::session::HostIdentity,
) -> anyhow::Result<()> {
    let cmd = vec![
        "sh".to_string(),
        "-c".to_string(),
        relay_script(host, nc_binary, container_port),
    ];
    let attached = runtime.exec_attached(container_id, &cmd, None).await?;

    let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();
    let mut exec_stdout = attached.stdout;
    let mut exec_stdin = attached.stdin;

    let container_to_tcp = async {
        tokio::io::copy(&mut exec_stdout, &mut tcp_write).await?;
        tcp_write.shutdown().await?;
        anyhow::Ok(())
    };

    let tcp_to_container = async {
        tokio::io::copy(&mut tcp_read, &mut exec_stdin).await?;
        exec_stdin.shutdown().await?;
        anyhow::Ok(())
    };

    tokio::select! {
        r = container_to_tcp => r?,
        r = tcp_to_container => r?,
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{LiveForwarder, live_forwarders_in, relay_script};
    use crate::session::HostIdentity;
    use crate::util::naming::workspace_hash;
    use crate::util::paths::DevHome;
    use std::path::Path;

    fn write_pid_file(home: &DevHome, name: &str, pid: u32) {
        std::fs::create_dir_all(home.forward_dir()).unwrap();
        std::fs::write(home.forward_dir().join(name), pid.to_string()).unwrap();
    }

    /// A pid nothing owns any more: a child that exited and was reaped.
    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    #[test]
    fn only_this_workspaces_live_forwarders_are_listed() {
        let root = tempfile::tempdir().unwrap();
        let home = DevHome::at(root.path());
        let workspace = Path::new("/work/myapp");
        let hash = workspace_hash(workspace);
        let other = workspace_hash(Path::new("/work/other"));
        let alive = std::process::id();

        write_pid_file(&home, &format!("{hash}-8080.pid"), alive);
        write_pid_file(&home, &format!("{hash}-3000.pid"), alive);
        write_pid_file(&home, &format!("{hash}-4000.pid"), dead_pid());
        write_pid_file(&home, &format!("{other}-5000.pid"), alive);
        write_pid_file(&home, &format!("{hash}.pid"), alive);
        std::fs::write(home.forward_dir().join(format!("{hash}-3000.name")), "x").unwrap();

        assert_eq!(
            live_forwarders_in(&home, workspace).unwrap(),
            vec![
                LiveForwarder {
                    host_port: 3000,
                    pid: alive
                },
                LiveForwarder {
                    host_port: 8080,
                    pid: alive
                },
            ]
        );
    }

    fn host() -> HostIdentity {
        HostIdentity {
            pid: 4131,
            start: "Tue Aug  5 08:56:01 2026".to_string(),
            tty: "-".to_string(),
        }
    }

    /// A relay records itself before connecting and clears the record after, so
    /// a long-running forward does not leave one file per connection behind.
    #[test]
    fn a_relay_records_itself_around_the_connection() {
        let script = relay_script(&host(), "nc", 5432);
        let recorded = script.find("> /tmp/.dev-session-$$").expect("recorded");
        let connected = script.find("nc 127.0.0.1 5432").expect("connected");
        let cleared = script.find("rm -f /tmp/.dev-session-$$").expect("cleared");
        assert!(recorded < connected && connected < cleared);
    }

    /// The relay's own status is what the forwarder reports on, so recording
    /// must not stand in for it.
    #[test]
    fn a_relay_still_reports_its_own_status() {
        let script = relay_script(&host(), "nc", 5432);
        assert!(script.contains("__dev_rc=$?"));
        assert!(script.ends_with("exit $__dev_rc"));
    }
}
