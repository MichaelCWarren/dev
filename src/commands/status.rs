use std::path::Path;

use crate::cmux::{Cmux, SESSION_PILL_STYLE, SHELL_KEY};
use crate::commands::shell::{SessionPill, session_pill_action};
use crate::commands::{status_ports, status_runtime};
use crate::devcontainer::DevcontainerConfig;
use crate::devcontainer::compose::load_workspace_config_or_warn;
use crate::runtime::{ContainerInfo, ContainerRuntime, ContainerState, detect_runtime};
use crate::session::{self, SessionMarker};
use crate::util::paths::DevHome;
use crate::util::process::exit_as_signalled;
use crate::util::workspace::main_checkout;
use crate::util::{find_config_source, workspace_folder_name, workspace_labels};

pub async fn run(
    workspace: &Path,
    runtime_override: Option<&str>,
    json: bool,
) -> anyhow::Result<()> {
    // Check for devcontainer config (informational only)
    if find_config_source(workspace).is_err() && !json {
        eprintln!(
            "No devcontainer configuration found in {}",
            workspace.display()
        );
    }

    let runtime = detect_runtime(runtime_override).await?;
    let labels = workspace_labels(workspace, None);
    let filters: Vec<String> = labels.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let containers = runtime.list_containers(&filters).await?;

    // Loaded once: for a recipe-backed workspace this is a full recipe
    // composition, and both the pill and the report want the same answer.
    let dev_home = DevHome::current();
    let config = load_workspace_config_or_warn(&dev_home, workspace, runtime.runtime_name())
        .map(|(_, config)| config);

    let sessions = collect_sessions(runtime.as_ref(), &containers).await;
    repaint_session_pill(
        workspace,
        runtime.as_ref(),
        &containers,
        &sessions,
        config.as_ref(),
    )
    .await;

    let interrupt = status_runtime::Interrupt::watch()?;
    let report = match status_runtime::build_report(
        workspace,
        runtime.as_ref(),
        &containers,
        config.as_ref(),
        &dev_home,
        &status_runtime::SystemSsh::default(),
        &interrupt,
    )
    .await
    {
        Ok(report) => report,
        Err(status_runtime::Interrupted(signal)) => exit_as_signalled(signal),
    };

    let (ports, port_warnings) = status_ports::build_report(&dev_home, workspace, &containers);
    crate::commands::print_warnings(&mut std::io::stderr(), port_warnings);

    if json {
        let items: Vec<serde_json::Value> = containers
            .iter()
            .zip(&sessions)
            .map(|(c, sessions)| container_json(c, sessions))
            .collect();
        let output = serde_json::json!({
            "containers": items,
            "ports": ports.ports_json(),
            "urls": ports.urls_json(),
            "runtime": report.to_json(),
        });
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else if containers.is_empty() {
        println!("No containers running for this workspace.");
        println!("Use `dev up` to start a container for this workspace.");
        print!("{}", ports.render());
        print!("{}", report.render());
    } else {
        println!("{:<30} {:<12} IMAGE", "NAME", "STATE");
        for c in &containers {
            println!(
                "{:<30} {:<12} {}",
                c.name,
                format!("{:?}", c.state),
                c.image
            );
        }
        print_sessions(&containers, &sessions);
        print!("{}", ports.render());
        print!("{}", report.render());
    }

    Ok(())
}

/// One container's recorded sessions, or the message of the read that failed.
type ContainerSessions = Result<Vec<(SessionMarker, bool)>, String>;

/// Read each running container's recorded sessions.
///
/// A container that cannot be read does not fail the status. The error is
/// kept, because to the pill it is not the same as zero live shells, and it
/// is reported as `sessionsError` in JSON or as a warning otherwise. A
/// container that is not running has none to read.
async fn collect_sessions(
    runtime: &dyn ContainerRuntime,
    containers: &[ContainerInfo],
) -> Vec<ContainerSessions> {
    let mut per_container = Vec::with_capacity(containers.len());
    for container in containers {
        let sessions = if container.state == ContainerState::Running {
            running_sessions(runtime, &container.id).await
        } else {
            Ok(Vec::new())
        };
        per_container.push(sessions);
    }
    per_container
}

/// A running container's sessions. An image with no `/bin/sh` has none: every
/// session is recorded through it. A daemon reporting that as a status (127)
/// already parses as no markers; one that declines the read outright is caught here.
async fn running_sessions(runtime: &dyn ContainerRuntime, container_id: &str) -> ContainerSessions {
    match session::list_sessions(runtime, container_id, None).await {
        Err(e) if runtime.exec_reports_missing_command(&e) => Ok(Vec::new()),
        read => read.map_err(|e| e.to_string()),
    }
}

/// What to list for one container. A failed read lists nothing; its error is
/// reported separately.
fn listed(sessions: &ContainerSessions) -> &[(SessionMarker, bool)] {
    sessions.as_deref().unwrap_or(&[])
}

/// The read the pill decides from: the running container's session list, or,
/// when this workspace has no running container, evidence of zero live
/// shells. `None` is a read that failed, or a git worktree with no container
/// of its own, whose shells may be in its main checkout's.
fn pill_evidence<'a>(
    workspace: &Path,
    containers: &[ContainerInfo],
    sessions: &'a [ContainerSessions],
) -> Option<&'a [(SessionMarker, bool)]> {
    match containers
        .iter()
        .zip(sessions)
        .find(|(c, _)| c.state == ContainerState::Running)
    {
        Some((_, sessions)) => sessions.as_deref().ok(),
        None => main_checkout(workspace).is_none().then_some(&[]),
    }
}

/// Correct a stale session pill without opening a shell.
///
/// `dev shell`'s own guard clears cleanly on a typed `exit`, but a `kill -9`
/// leaves the pill up with nothing left to clear it; this is the other place
/// that reads the live session list and can notice. It holds no guard: the
/// decision below is the whole of what `dev status` does to the pill, and
/// exiting is not by itself a reason to take a live shell's pill down. A
/// workspace whose config did not load gets no pill decision at all; either
/// way `dev status` prints nothing new, including on a broken config.
async fn repaint_session_pill(
    workspace: &Path,
    runtime: &dyn ContainerRuntime,
    containers: &[ContainerInfo],
    sessions: &[ContainerSessions],
    config: Option<&DevcontainerConfig>,
) {
    let Some(config) = config else {
        return;
    };
    let cmux = Cmux::detect(config.cmux_status_enabled());
    if !cmux.available() {
        return;
    }
    match session_pill_action(
        pill_evidence(workspace, containers, sessions),
        std::process::id(),
        false,
        &workspace_folder_name(workspace),
        runtime.runtime_name(),
    ) {
        SessionPill::Show(value) => cmux.set_status(SHELL_KEY, &value, SESSION_PILL_STYLE),
        SessionPill::Clear => cmux.clear_status(SHELL_KEY),
        SessionPill::Leave => return,
    }
    // Nothing here holds a guard whose drop would do this, and the worker
    // dies with the process.
    cmux.flush().await;
}

fn container_json(container: &ContainerInfo, sessions: &ContainerSessions) -> serde_json::Value {
    let mut value = serde_json::json!({
        "id": container.id,
        "name": container.name,
        "state": format!("{:?}", container.state),
        "image": container.image,
        "sessions": listed(sessions).iter().map(session_json).collect::<Vec<_>>(),
    });
    if let Err(message) = sessions {
        value["sessionsError"] = serde_json::Value::from(message.as_str());
    }
    value
}

fn session_json(entry: &(SessionMarker, bool)) -> serde_json::Value {
    let (marker, live) = entry;
    serde_json::json!({
        "kind": format!("{:?}", marker.kind).to_lowercase(),
        "containerPid": marker.container_pid,
        "hostPid": marker.host_pid,
        "hostTty": marker.host_tty,
        "live": live,
    })
}

fn session_read_warnings(
    containers: &[ContainerInfo],
    sessions: &[ContainerSessions],
) -> Vec<String> {
    containers
        .iter()
        .zip(sessions)
        .filter_map(|(container, sessions)| match sessions {
            Err(message) => Some(format!(
                "Warning: could not read sessions in {}: {message}",
                container.name
            )),
            Ok(_) => None,
        })
        .collect()
}

/// Show which sessions belong to a client that is still around.
///
/// Told apart by the client's terminal, because from inside the container every
/// session looks the same — identical command, identical state, no way to know
/// which one the user is sitting in front of.
fn print_sessions(containers: &[ContainerInfo], sessions: &[ContainerSessions]) {
    crate::commands::print_warnings(
        &mut std::io::stderr(),
        session_read_warnings(containers, sessions),
    );
    let total: usize = sessions.iter().map(|sessions| listed(sessions).len()).sum();
    if total == 0 {
        return;
    }
    println!();
    println!("{:<30} {:<10} {:<10} STATE", "CONTAINER", "SESSION", "TTY");
    for (container, sessions) in containers.iter().zip(sessions) {
        for (marker, live) in listed(sessions) {
            println!(
                "{:<30} {:<10} {:<10} {}",
                container.name,
                format!("{:?}", marker.kind).to_lowercase(),
                marker.host_tty,
                if *live { "live" } else { "orphaned" },
            );
        }
    }
    if sessions.iter().flat_map(listed).any(|(_, live)| !live) {
        println!("\nOrphaned sessions are reaped by the next `dev shell`.");
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ContainerSessions, collect_sessions, container_json, pill_evidence, session_read_warnings,
    };
    use crate::commands::shell::{SessionPill, session_pill_action};
    use crate::devcontainer::secrets::SecretValue;
    use crate::error::DevError;
    use crate::runtime::{
        AttachedExec, BoxFut, ContainerConfig, ContainerInfo, ContainerRuntime, ContainerState,
        ExecResult, ImageMetadata,
    };
    use crate::util::workspace::link_worktree;
    use std::collections::HashMap;
    use std::path::Path;

    fn unused<T>() -> BoxFut<'static, T> {
        Box::pin(async { Err(DevError::Runtime("unused fake runtime method".into())) })
    }

    /// A runtime whose only interesting answer is what a session read gets:
    /// either the recorded markers or a failure.
    struct StatusFakeRuntime {
        reply: Option<String>,
        exit_code: i32,
        /// Stands in for an image with no `/bin/sh`, which the daemon
        /// declines to exec.
        without_a_shell: bool,
    }

    impl StatusFakeRuntime {
        fn answering(reply: &str) -> Self {
            Self {
                reply: Some(reply.to_string()),
                exit_code: 0,
                without_a_shell: false,
            }
        }

        fn exiting(mut self, exit_code: i32) -> Self {
            self.exit_code = exit_code;
            self
        }

        fn failing() -> Self {
            Self {
                reply: None,
                exit_code: 0,
                without_a_shell: false,
            }
        }

        fn without_a_shell() -> Self {
            Self {
                reply: None,
                exit_code: 0,
                without_a_shell: true,
            }
        }
    }

    impl ContainerRuntime for StatusFakeRuntime {
        fn runtime_name(&self) -> &'static str {
            "fake"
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
            _cmd: &[String],
            _user: Option<&str>,
            _workdir: Option<&str>,
            _env: &[(String, SecretValue)],
        ) -> BoxFut<'_, ExecResult> {
            if self.without_a_shell {
                return Box::pin(async {
                    Err(DevError::Runtime(
                        r#"exec: "/bin/sh": no such file or directory"#.into(),
                    ))
                });
            }
            let Some(stdout) = self.reply.clone() else {
                return Box::pin(async { Err(DevError::Runtime("session read failed".into())) });
            };
            let exit_code = self.exit_code;
            Box::pin(async move {
                Ok(ExecResult {
                    exit_code,
                    stdout,
                    stderr: String::new(),
                })
            })
        }
        fn exec_reports_missing_command(&self, error: &DevError) -> bool {
            matches!(error, DevError::Runtime(message) if message.contains("no such file"))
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
        fn inspect_container(&self, _id: &str) -> BoxFut<'_, ContainerInfo> {
            unused()
        }
        fn list_containers(&self, _label_filters: &[String]) -> BoxFut<'_, Vec<ContainerInfo>> {
            unused()
        }
        fn image_exists(&self, _image: &str) -> BoxFut<'_, bool> {
            unused()
        }
        fn inspect_image_metadata(&self, _image: &str) -> BoxFut<'_, ImageMetadata> {
            unused()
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

    fn container(state: ContainerState) -> ContainerInfo {
        ContainerInfo {
            id: "container-id".to_string(),
            name: "container".to_string(),
            state,
            labels: HashMap::new(),
            image: "ubuntu:24.04".to_string(),
            ports: Vec::new(),
        }
    }

    /// A `dev status` that could not read a container is not a `dev status`
    /// that found no shells: pass the failure on, or the pill decides zero
    /// from it and a live `dev shell` loses its pill to an unrelated command.
    #[tokio::test]
    async fn a_session_read_that_failed_is_carried_as_a_failure() {
        let containers = vec![container(ContainerState::Running)];
        let sessions = collect_sessions(&StatusFakeRuntime::failing(), &containers).await;

        assert!(sessions[0].is_err(), "{sessions:?}");
        assert!(matches!(
            session_pill_action(
                pill_evidence(Path::new("/myproject"), &containers, &sessions),
                std::process::id(),
                false,
                "myproject",
                "fake",
            ),
            SessionPill::Leave
        ));
    }

    #[tokio::test]
    async fn a_session_read_that_answered_is_carried_as_a_list() {
        let containers = vec![container(ContainerState::Running)];
        let marker = format!("720 720 {} - shell ttys001", std::process::id());
        let sessions = collect_sessions(&StatusFakeRuntime::answering(&marker), &containers).await;

        assert_eq!(sessions[0].as_deref().ok().map(<[_]>::len), Some(1));
    }

    /// A container that is not running has no sessions to read, and nothing
    /// was asked of the runtime to find that out.
    #[tokio::test]
    async fn a_stopped_container_reads_as_no_sessions() {
        let containers = vec![container(ContainerState::Stopped)];
        let sessions = collect_sessions(&StatusFakeRuntime::failing(), &containers).await;

        assert_eq!(sessions[0].as_deref().ok(), Some(&[][..]));
    }

    /// `kill -9` a shell, then `dev down`: the pill is stranded and there is
    /// no running container left to count. That is still evidence of zero
    /// shells, and the next `dev status` is the only thing left to act on it.
    #[test]
    fn no_running_container_is_evidence_of_zero_shells() {
        for containers in [vec![], vec![container(ContainerState::Stopped)]] {
            let sessions: Vec<ContainerSessions> =
                containers.iter().map(|_| Ok(Vec::new())).collect();
            assert!(
                matches!(
                    session_pill_action(
                        pill_evidence(Path::new("/myproject"), &containers, &sessions),
                        std::process::id(),
                        false,
                        "myproject",
                        "fake",
                    ),
                    SessionPill::Clear
                ),
                "{containers:?}"
            );
        }
    }

    /// `dev shell` in a worktree may be in the main checkout's container.
    #[test]
    fn a_worktree_with_no_container_is_no_evidence_about_its_shells() {
        let dir = tempfile::tempdir().unwrap();
        let git_dir = dir.path().join("app/.git/worktrees/fix");
        let worktree = dir.path().join("fix");
        link_worktree(&git_dir, &worktree, git_dir.to_str().unwrap());

        assert!(pill_evidence(&worktree, &[], &[]).is_none());
    }

    #[tokio::test]
    async fn a_running_container_lists_its_sessions_with_no_error_key() {
        let pid = std::process::id();
        let reply = format!("720 720 {pid} - exec ttys001\n731 731 0 - shell ttys002");
        let containers = vec![container(ContainerState::Running)];
        let sessions = collect_sessions(&StatusFakeRuntime::answering(&reply), &containers).await;

        assert_eq!(
            container_json(&containers[0], &sessions[0]),
            serde_json::json!({
                "id": "container-id",
                "name": "container",
                "state": "Running",
                "image": "ubuntu:24.04",
                "sessions": [
                    {"kind": "exec", "containerPid": 720, "hostPid": pid, "hostTty": "ttys001", "live": true},
                    {"kind": "shell", "containerPid": 731, "hostPid": 0, "hostTty": "ttys002", "live": false},
                ],
            })
        );
    }

    #[tokio::test]
    async fn a_failed_session_read_reports_its_error_beside_an_empty_list() {
        let containers = vec![container(ContainerState::Running)];
        let sessions = collect_sessions(&StatusFakeRuntime::failing(), &containers).await;

        assert_eq!(
            container_json(&containers[0], &sessions[0]),
            serde_json::json!({
                "id": "container-id",
                "name": "container",
                "state": "Running",
                "image": "ubuntu:24.04",
                "sessions": [],
                "sessionsError": "Container runtime error: session read failed",
            })
        );
    }

    /// No session can be recorded in an image without `/bin/sh`, so the
    /// failed read is not worth a warning on every `dev status`.
    #[tokio::test]
    async fn a_container_without_a_shell_reports_no_sessions_and_no_error() {
        let containers = vec![container(ContainerState::Running)];
        let sessions = collect_sessions(&StatusFakeRuntime::without_a_shell(), &containers).await;

        assert_eq!(
            container_json(&containers[0], &sessions[0]),
            serde_json::json!({
                "id": "container-id",
                "name": "container",
                "state": "Running",
                "image": "ubuntu:24.04",
                "sessions": [],
            })
        );
    }

    /// The other shape a missing shell takes: Docker Desktop accepts the exec
    /// and reports the start failure as status 127 on stdout.
    #[tokio::test]
    async fn a_missing_shell_reported_as_a_status_reads_as_no_sessions() {
        let containers = vec![container(ContainerState::Running)];
        let reply = "OCI runtime exec failed: exec failed: unable to start container process: \
                     exec: \"/bin/sh\": stat /bin/sh: no such file or directory";
        let runtime = StatusFakeRuntime::answering(reply).exiting(127);
        let sessions = collect_sessions(&runtime, &containers).await;

        assert_eq!(sessions[0].as_deref().ok(), Some(&[][..]));
    }

    #[tokio::test]
    async fn a_stopped_container_reports_no_sessions_and_no_error() {
        let containers = vec![container(ContainerState::Stopped)];
        let sessions = collect_sessions(&StatusFakeRuntime::failing(), &containers).await;

        assert_eq!(
            container_json(&containers[0], &sessions[0]),
            serde_json::json!({
                "id": "container-id",
                "name": "container",
                "state": "Stopped",
                "image": "ubuntu:24.04",
                "sessions": [],
            })
        );
    }

    #[test]
    fn a_failed_session_read_is_warned_about_by_container_name() {
        let containers = vec![
            container(ContainerState::Running),
            ContainerInfo {
                name: "other".to_string(),
                ..container(ContainerState::Running)
            },
        ];
        let sessions: Vec<ContainerSessions> = vec![Err("boom".to_string()), Ok(Vec::new())];

        assert_eq!(
            session_read_warnings(&containers, &sessions),
            vec!["Warning: could not read sessions in container: boom".to_string()]
        );
    }
}
