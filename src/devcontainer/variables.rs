use std::path::Path;

pub(crate) fn default_container_workspace_folder(workspace: &Path) -> String {
    format!(
        "/workspaces/{}",
        crate::util::workspace_folder_name(workspace)
    )
}

fn basename(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

pub struct VariableContext<'a> {
    workspace: &'a Path,
    remote_user: Option<&'a str>,
    container_workspace_folder: String,
}

impl<'a> VariableContext<'a> {
    pub fn new(
        workspace: &'a Path,
        remote_user: Option<&'a str>,
        container_workspace_folder: String,
    ) -> Self {
        Self {
            workspace,
            remote_user,
            container_workspace_folder,
        }
    }

    pub fn with_default_folder(workspace: &'a Path, remote_user: Option<&'a str>) -> Self {
        Self::new(
            workspace,
            remote_user,
            default_container_workspace_folder(workspace),
        )
    }

    /// Expand every recognised `${...}` in `s`; unrecognised ones stay literal.
    pub fn substitute(&self, s: &str) -> String {
        let mut result = String::with_capacity(s.len());
        let bytes = s.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            if i + 1 < bytes.len() && bytes[i] == b'$' && bytes[i + 1] == b'{' {
                // Find the closing brace
                if let Some(close) = s[i..].find('}') {
                    let expr = &s[i + 2..i + close]; // content between ${ and }
                    if let Some(expanded) = expand_variable(expr, self) {
                        result.push_str(&expanded);
                        i += close + 1;
                        continue;
                    }
                }
            }
            result.push(s[i..].chars().next().unwrap());
            i += s[i..].chars().next().unwrap().len_utf8();
        }

        result
    }
}

/// Expand devcontainer variables in a string.
///
/// Supported variables:
/// - `${localEnv:VAR}` — value of host env var, empty string if unset
/// - `${localEnv:VAR:default}` — value of host env var, `default` if unset
/// - `${containerEnv:VAR}` / `${remoteEnv:VAR}` — expanded using `remote_user`
/// - `${localWorkspaceFolder}` — workspace path on host
/// - `${localWorkspaceFolderBasename}` — basename of workspace path
/// - `${containerWorkspaceFolder}` — workspace path inside the container; here the
///   default `/workspaces/<basename>`. A [`VariableContext`] built from a config
///   supplies the effective `workspaceFolder` instead.
/// - `${containerWorkspaceFolderBasename}` — basename of the container workspace folder
/// - `${devcontainerId}` — stable per-workspace id (see [`crate::util::naming::devcontainer_id`])
///
/// `containerEnv` / `remoteEnv` variables that depend on the remote user (e.g.
/// `HOME`) are expanded using `remote_user`.
pub fn substitute_variables_with_user(
    s: &str,
    workspace: &Path,
    remote_user: Option<&str>,
) -> String {
    VariableContext::with_default_folder(workspace, remote_user).substitute(s)
}

/// Derive the home directory for a given user name.
fn home_for_user(user: &str) -> String {
    if user == "root" {
        "/root".to_string()
    } else {
        format!("/home/{user}")
    }
}

/// Try to expand a single variable expression (the content between `${` and `}`).
/// Returns `None` if the expression is not a recognised variable (leave as-is).
fn expand_variable(expr: &str, ctx: &VariableContext) -> Option<String> {
    if let Some(rest) = expr.strip_prefix("localEnv:") {
        // rest is either "VAR" or "VAR:default"
        let (var_name, default) = match rest.find(':') {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, ""),
        };
        Some(std::env::var(var_name).unwrap_or_else(|_| default.to_string()))
    } else if let Some(var_name) = expr
        .strip_prefix("containerEnv:")
        .or_else(|| expr.strip_prefix("remoteEnv:"))
    {
        // Expand known container/remote env vars based on remoteUser.
        match var_name {
            "HOME" => Some(home_for_user(ctx.remote_user.unwrap_or("root"))),
            _ => None,
        }
    } else if expr == "localWorkspaceFolder" {
        Some(ctx.workspace.to_string_lossy().into_owned())
    } else if expr == "localWorkspaceFolderBasename" {
        Some(basename(ctx.workspace))
    } else if expr == "devcontainerId" {
        Some(crate::util::naming::devcontainer_id(ctx.workspace))
    } else if expr == "containerWorkspaceFolder" {
        Some(ctx.container_workspace_folder.clone())
    } else if expr == "containerWorkspaceFolderBasename" {
        Some(basename(Path::new(&ctx.container_workspace_folder)))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn devcontainer_id_expands_to_a_stable_workspace_hash() {
        let workspace = PathBuf::from("/home/user/project");
        let expanded = substitute_variables_with_user(
            "dind-var-lib-docker-${devcontainerId}",
            &workspace,
            None,
        );

        let id = expanded
            .strip_prefix("dind-var-lib-docker-")
            .expect("prefix must survive substitution");
        assert_eq!(id.len(), 64, "the id is a full sha256 hex digest");
        assert!(
            id.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );

        assert_eq!(
            expanded,
            substitute_variables_with_user(
                "dind-var-lib-docker-${devcontainerId}",
                &workspace,
                None
            ),
            "the id is stable across calls"
        );
        assert_ne!(
            expanded,
            substitute_variables_with_user(
                "dind-var-lib-docker-${devcontainerId}",
                &PathBuf::from("/home/user/other"),
                None
            ),
            "different workspaces get different ids"
        );
    }

    #[test]
    fn test_no_variables() {
        let workspace = PathBuf::from("/home/user/project");
        assert_eq!(
            substitute_variables_with_user("hello world", &workspace, None),
            "hello world"
        );
    }

    #[test]
    fn test_local_env_set() {
        let workspace = PathBuf::from("/home/user/project");
        // SAFETY: test-only; tests run serially with --test-threads=1 or use unique var names.
        unsafe { std::env::set_var("DEV_TEST_VAR", "/tmp/test") };
        assert_eq!(
            substitute_variables_with_user("${localEnv:DEV_TEST_VAR}/file", &workspace, None),
            "/tmp/test/file"
        );
        unsafe { std::env::remove_var("DEV_TEST_VAR") };
    }

    #[test]
    fn test_local_env_unset() {
        let workspace = PathBuf::from("/home/user/project");
        unsafe { std::env::remove_var("DEV_TEST_NONEXISTENT") };
        assert_eq!(
            substitute_variables_with_user(
                "pre-${localEnv:DEV_TEST_NONEXISTENT}-post",
                &workspace,
                None
            ),
            "pre--post"
        );
    }

    #[test]
    fn test_local_env_default() {
        let workspace = PathBuf::from("/home/user/project");
        unsafe { std::env::remove_var("DEV_TEST_NONEXISTENT2") };
        assert_eq!(
            substitute_variables_with_user(
                "${localEnv:DEV_TEST_NONEXISTENT2:fallback}",
                &workspace,
                None
            ),
            "fallback"
        );
    }

    #[test]
    fn test_local_env_set_ignores_default() {
        let workspace = PathBuf::from("/home/user/project");
        unsafe { std::env::set_var("DEV_TEST_VAR2", "actual") };
        assert_eq!(
            substitute_variables_with_user("${localEnv:DEV_TEST_VAR2:fallback}", &workspace, None),
            "actual"
        );
        unsafe { std::env::remove_var("DEV_TEST_VAR2") };
    }

    #[test]
    fn test_container_env_home_with_user() {
        let workspace = PathBuf::from("/home/user/project");
        assert_eq!(
            substitute_variables_with_user(
                "${containerEnv:HOME}/scripts",
                &workspace,
                Some("vscode")
            ),
            "/home/vscode/scripts"
        );
    }

    #[test]
    fn test_container_env_home_root() {
        let workspace = PathBuf::from("/home/user/project");
        assert_eq!(
            substitute_variables_with_user(
                "${containerEnv:HOME}/scripts",
                &workspace,
                Some("root")
            ),
            "/root/scripts"
        );
    }

    #[test]
    fn test_container_env_unknown_left_as_is() {
        let workspace = PathBuf::from("/home/user/project");
        assert_eq!(
            substitute_variables_with_user("${containerEnv:PATH}", &workspace, None),
            "${containerEnv:PATH}"
        );
    }

    #[test]
    fn test_remote_env_home() {
        let workspace = PathBuf::from("/home/user/project");
        assert_eq!(
            substitute_variables_with_user("${remoteEnv:HOME}/.config", &workspace, Some("dev")),
            "/home/dev/.config"
        );
    }

    #[test]
    fn test_local_workspace_folder() {
        let workspace = PathBuf::from("/home/user/project");
        assert_eq!(
            substitute_variables_with_user("${localWorkspaceFolder}/sub", &workspace, None),
            "/home/user/project/sub"
        );
    }

    #[test]
    fn test_local_workspace_folder_basename() {
        let workspace = PathBuf::from("/home/user/project");
        assert_eq!(
            substitute_variables_with_user(
                "/workspaces/${localWorkspaceFolderBasename}",
                &workspace,
                None
            ),
            "/workspaces/project"
        );
    }

    #[test]
    fn test_multiple_variables() {
        let workspace = PathBuf::from("/home/user/project");
        unsafe { std::env::set_var("DEV_TEST_MULTI", "value") };
        assert_eq!(
            substitute_variables_with_user(
                "source=${localEnv:DEV_TEST_MULTI},target=/workspaces/${localWorkspaceFolderBasename}",
                &workspace,
                None
            ),
            "source=value,target=/workspaces/project"
        );
        unsafe { std::env::remove_var("DEV_TEST_MULTI") };
    }

    #[test]
    fn test_container_workspace_folder() {
        let workspace = PathBuf::from("/home/user/project");
        assert_eq!(
            substitute_variables_with_user("${containerWorkspaceFolder}/src", &workspace, None),
            "/workspaces/project/src"
        );
    }

    #[test]
    fn container_workspace_folder_follows_the_context_folder() {
        let workspace = PathBuf::from("/home/user/project");
        let ctx = VariableContext::new(&workspace, None, "/Users/me/code/project".to_string());
        assert_eq!(
            ctx.substitute("${containerWorkspaceFolder}/node_modules"),
            "/Users/me/code/project/node_modules"
        );
    }

    #[test]
    fn container_workspace_folder_basename_expands() {
        let workspace = PathBuf::from("/home/user/project");
        let ctx = VariableContext::new(&workspace, None, "/srv/app/api".to_string());
        assert_eq!(ctx.substitute("${containerWorkspaceFolderBasename}"), "api");
        assert_eq!(
            substitute_variables_with_user("${containerWorkspaceFolderBasename}", &workspace, None),
            "project"
        );
    }

    #[test]
    fn test_mount_string_with_local_env() {
        let workspace = PathBuf::from("/home/user/project");
        unsafe { std::env::set_var("DEV_TEST_HOME", "/home/user") };
        let input = "source=${localEnv:DEV_TEST_HOME}/.config/omp/theme.json,target=/home/vscode/.config/omp/theme.json,type=bind";
        let expected = "source=/home/user/.config/omp/theme.json,target=/home/vscode/.config/omp/theme.json,type=bind";
        assert_eq!(
            substitute_variables_with_user(input, &workspace, None),
            expected
        );
        unsafe { std::env::remove_var("DEV_TEST_HOME") };
    }
}
