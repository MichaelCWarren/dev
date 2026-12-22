use std::path::{Path, PathBuf};

use crate::devcontainer::config::DevcontainerConfig;
use crate::devcontainer::variables::default_container_workspace_folder;
use crate::runtime::{ContainerRuntime, find_running_container};
use crate::util::workspace::main_checkout;

/// The workspace whose container `dev exec` and `dev shell` enter, and the git
/// worktree they were asked for when that container is the main checkout's.
pub(crate) struct SessionWorkspace {
    /// Config, secrets and the container all come from here.
    pub(crate) owner: PathBuf,
    worktree: Option<PathBuf>,
}

impl From<&Path> for SessionWorkspace {
    fn from(workspace: &Path) -> Self {
        Self {
            owner: workspace.to_path_buf(),
            worktree: None,
        }
    }
}

impl SessionWorkspace {
    /// A worktree's own running container wins, then its main checkout's.
    pub(crate) async fn find(
        runtime: &dyn ContainerRuntime,
        workspace: &Path,
    ) -> anyhow::Result<Self> {
        let Some(main) = main_checkout(workspace) else {
            return Ok(workspace.into());
        };
        if find_running_container(runtime, workspace).await?.is_some() {
            return Ok(workspace.into());
        }
        if find_running_container(runtime, &main).await?.is_none() {
            anyhow::bail!(
                "No running container found for this worktree or its main checkout {}. \
                 Run `dev up` in one of them first.",
                main.display()
            );
        }
        Ok(Self {
            owner: main,
            worktree: Some(workspace.to_path_buf()),
        })
    }

    /// The directory the session starts in: the worktree's folder, else the
    /// config's `workspaceFolder` as `dev up` resolves it, so a session lands
    /// where the lifecycle hooks ran.
    pub(crate) async fn workdir(
        &self,
        runtime: &dyn ContainerRuntime,
        container_id: &str,
        config: Option<&DevcontainerConfig>,
        user: Option<&str>,
    ) -> anyhow::Result<String> {
        let Some(worktree) = &self.worktree else {
            return Ok(match config {
                Some(config) => config.workspace_folder_path(&self.owner, user)?,
                None => default_container_workspace_folder(&self.owner),
            });
        };
        for folder in self.worktree_folders(worktree, config, user)? {
            // The `.git` file, because Docker leaves an empty folder at the
            // parents of a mount point.
            let probe = ["test", "-f", &format!("{folder}/.git")].map(str::to_string);
            let result = runtime.exec(container_id, &probe, user, None, &[]).await?;
            match result.exit_code {
                0 => return Ok(folder),
                1 => {}
                // An image with no `test`, say: that proves nothing about mounts.
                code => anyhow::bail!(
                    "Could not check whether the container for {} has the worktree {}: \
                     `test` exited {code}. {}{}",
                    self.owner.display(),
                    worktree.display(),
                    result.stdout.trim(),
                    result.stderr.trim()
                ),
            }
        }
        anyhow::bail!(
            "The container for {} is running, but the worktree {} is not mounted in it. \
             Add a mount for it, or run `dev up` here to give the worktree its own container.",
            self.owner.display(),
            worktree.display()
        )
    }

    /// Where the container could have the worktree: inside the main checkout's
    /// mount, or mounted at its host path.
    fn worktree_folders(
        &self,
        worktree: &Path,
        config: Option<&DevcontainerConfig>,
        user: Option<&str>,
    ) -> anyhow::Result<Vec<String>> {
        let mut folders = Vec::new();
        if let Ok(relative) = worktree.strip_prefix(&self.owner) {
            let under = |mount: &Path| mount.join(relative).display().to_string();
            match config {
                // The compose file mounts the checkout, so all `dev` knows is
                // that `workspaceFolder` is somewhere inside it.
                Some(config) if config.is_compose() => {
                    let folder = config.container_workspace_folder(&self.owner, user);
                    folders.extend(Path::new(&folder).ancestors().map(under));
                }
                Some(config) => {
                    let mount = config.workspace_mount_target(&self.owner, user)?;
                    folders.push(under(Path::new(&mount)));
                }
                None => {
                    let mount = default_container_workspace_folder(&self.owner);
                    folders.push(under(Path::new(&mount)));
                }
            }
        }
        folders.push(worktree.display().to_string());
        Ok(folders)
    }
}
