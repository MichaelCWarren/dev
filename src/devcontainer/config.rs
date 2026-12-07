use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::default::Default;
use std::path::Path;

use super::variables::{VariableContext, default_container_workspace_folder};
use crate::error::DevError;
use crate::runtime::PortMapping;

/// A port entry in the `forwardPorts` array: either a plain number or a "host:container" string.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum PortEntry {
    Plain(u16),
    Mapping(String),
}

impl PortEntry {
    fn into_port_mapping(self) -> Result<PortMapping, String> {
        match self {
            PortEntry::Plain(p) => Ok(PortMapping {
                host: p,
                container: p,
            }),
            PortEntry::Mapping(s) => {
                let (host_str, container_str) = s
                    .split_once(':')
                    .ok_or_else(|| format!("invalid port mapping: {s}"))?;
                let host: u16 = host_str
                    .parse()
                    .map_err(|_| format!("invalid host port in: {s}"))?;
                let container: u16 = container_str
                    .parse()
                    .map_err(|_| format!("invalid container port in: {s}"))?;
                Ok(PortMapping { host, container })
            }
        }
    }
}

fn deserialize_forward_ports<'de, D>(deserializer: D) -> Result<Option<Vec<PortMapping>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let entries: Option<Vec<PortEntry>> = Option::deserialize(deserializer)?;
    match entries {
        None => Ok(None),
        Some(v) => {
            let mappings: Result<Vec<PortMapping>, String> =
                v.into_iter().map(|e| e.into_port_mapping()).collect();
            mappings.map(Some).map_err(serde::de::Error::custom)
        }
    }
}

/// A lifecycle command can be a single string, a list of strings, or named parallel commands.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum LifecycleCommand {
    Single(String),
    Multiple(Vec<String>),
    Parallel(BTreeMap<String, String>),
}

/// Build configuration within devcontainer.json.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct BuildConfig {
    pub dockerfile: String,
    pub context: Option<String>,
    pub args: Option<HashMap<String, String>>,
}

/// The `dockerComposeFile` field can be a single path or an array of paths.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum DockerComposeFile {
    Single(String),
    Multiple(Vec<String>),
}

impl DockerComposeFile {
    /// Return all compose file paths as a Vec.
    pub fn files(&self) -> Vec<&str> {
        match self {
            DockerComposeFile::Single(s) => vec![s.as_str()],
            DockerComposeFile::Multiple(v) => v.iter().map(|s| s.as_str()).collect(),
        }
    }
}

/// A mount entry in devcontainer.json's `mounts` array: either a plain Docker-formatted string
/// (short `/host:/container[:ro]` or long `source=X,target=Y,type=bind[,readonly]`)
/// or an object with the mount spec fields. This matches the [devcontainer schema](https://github.com/devcontainers/spec/blob/c95ffeed1d059abfe9ffbe79762dc2fa4e7c2421/schemas/devContainer.base.schema.json).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum MountSpec {
    Plain(String),
    Object(MountObject),
}

/// Object-form mount specification fields (all optional per the devcontainer schema).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct MountObject {
    pub source: Option<String>,
    pub target: Option<String>,
    #[serde(default)]
    pub r#type: Option<String>,
    #[serde(default)]
    pub readonly: Option<bool>,
    #[serde(default)]
    pub consistency: Option<String>,
}

impl MountSpec {
    /// Substitute variables in this mount entry and convert to a Docker long-form
    /// string suitable for both the bind-mount parser (`parse_single_mount`) and
    /// the compose override emitter (`mount_to_compose_volume`).
    ///
    /// For string-form mounts this is just variable substitution. For object-form
    /// mounts it substitutes `source`/`target` fields and emits a long-form string.
    /// Returns the substituted string, or `None` if the object lacked `source`/`target`.
    pub fn substitute_and_emit(&self, vars: &VariableContext) -> Option<String> {
        match self {
            MountSpec::Plain(s) => Some(vars.substitute(s)),
            MountSpec::Object(o) => {
                let src = vars.substitute(o.source.as_deref()?);
                let tgt = vars.substitute(o.target.as_deref()?);
                let ty = o.r#type.as_deref().unwrap_or("bind");
                let ro = o.readonly.unwrap_or(false);
                Some(format!("source={src},target={tgt},type={ty},readonly={ro}"))
            }
        }
    }
}

/// Parsed devcontainer.json configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct DevcontainerConfig {
    pub name: Option<String>,
    pub image: Option<String>,
    pub build: Option<BuildConfig>,
    pub docker_compose_file: Option<DockerComposeFile>,
    pub service: Option<String>,
    pub workspace_folder: Option<String>,
    /// Full `--mount` string for `docker run`, per the devcontainer spec.
    /// Example: `"source=${localWorkspaceFolder},target=/workspace,type=bind"`.
    /// When set, the `target=` segment takes precedence over `workspace_folder`
    /// for the effective bind mount destination.
    pub workspace_mount: Option<String>,
    pub features: Option<HashMap<String, serde_json::Value>>,
    #[serde(default, deserialize_with = "deserialize_forward_ports")]
    pub forward_ports: Option<Vec<PortMapping>>,
    pub remote_user: Option<String>,
    pub remote_env: Option<HashMap<String, String>>,
    pub container_env: Option<HashMap<String, String>>,
    pub mounts: Option<Vec<MountSpec>>,
    /// Named Docker volumes to mount into the container.
    /// Format: `"volume-name:/container/path"` or `"volume-name:/container/path:ro"`
    pub volumes: Option<Vec<String>>,
    pub run_args: Option<Vec<String>>,
    pub on_create_command: Option<LifecycleCommand>,
    pub update_content_command: Option<LifecycleCommand>,
    pub post_create_command: Option<LifecycleCommand>,
    pub post_start_command: Option<LifecycleCommand>,
    pub post_attach_command: Option<LifecycleCommand>,
    pub initialize_command: Option<LifecycleCommand>,
    pub customize: Option<serde_json::Value>,
    /// Hostnames for the `.test` routes Caddy serves, keyed by **host** port.
    ///
    /// A dev-only extension, not part of the devcontainer spec — other tooling
    /// ignores it. Without an entry a port falls back to the derived name
    /// (`<folder>.test` for the first port, `<folder>-<port>.test` for the
    /// rest). See `crate::caddy::qualify_hostname` for how a value becomes a
    /// hostname.
    pub caddy: Option<HashMap<String, String>>,
    /// Whether to update the remote user's UID/GID to match the host user.
    #[serde(rename = "updateRemoteUserUID")]
    pub update_remote_user_uid: Option<bool>,
    /// Dotfiles configuration for cloning a user's dotfiles repo into the container.
    pub dotfiles: Option<DotfilesConfig>,
    /// Cmux status reporting configuration.
    pub cmux: Option<CmuxSettings>,
    /// SSH agent relay configuration.
    pub ssh_agent: Option<SshAgentSettings>,
    /// SSH server configuration.
    pub ssh_server: Option<SshServerSettings>,
    /// usher job queue configuration.
    pub usher: Option<UsherSettings>,
}

/// Configuration for cloning a dotfiles repository into the container.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
pub struct DotfilesConfig {
    /// Git repository URL to clone (e.g. "https://github.com/user/dotfiles.git").
    pub repository: String,
    /// Target path inside the container (default: "~/dotfiles").
    pub target_path: Option<String>,
    /// Command to run after cloning (e.g. "~/dotfiles/install.sh").
    pub install_command: Option<String>,
}

/// Configuration for cmux status reporting integration.
///
/// A dev-only extension, not part of the devcontainer spec — other tooling
/// ignores it. `status` gates the cmux sidebar reporting through `cmux_status_enabled`.
/// `agent` is reserved and read by nothing.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CmuxSettings {
    /// Whether to enable cmux status reporting.
    pub status: bool,
    /// Reserved for future use; read by nothing until the transport lands.
    #[allow(dead_code)]
    pub agent: bool,
}

/// Configuration for the host-side SSH agent relay.
///
/// A dev-only extension, not part of the devcontainer spec — other tooling
/// ignores it. `relay` is the project's request, read through
/// `ssh_agent_relay_requested`.
///
/// The base config's matching grant, `sshAgent.allowRelay`, is deliberately
/// not a field here. It would arrive on this struct through the merge, where
/// a project layer can set it, and reading the grant off a value a project
/// can write is the hole the two key names exist to close. It is read from
/// the base file alone, by [`crate::runtime::ssh_agent_relay_allowed_in`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SshAgentSettings {
    /// Whether this project asks for the host-side SSH agent relay.
    pub relay: bool,
}

/// A dev-only extension, not part of the devcontainer spec — other tooling
/// ignores it.
///
/// Unlike `sshAgent.relay`, the base layer is allowed to turn this on:
/// enabling it opens no path to host credentials, because reaching sshd takes
/// the per-workspace client key that only the host holds.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SshServerSettings {
    /// Whether the image carries OpenSSH's server for `dev`'s per-connection sshd.
    pub enabled: bool,
}

/// A dev-only extension, not part of the devcontainer spec, so other tooling
/// ignores it.
///
/// The base layer may turn this on, like `sshServer`. The feature it adds is
/// not carried by `dev`: `usherd install` writes it to `~/.usher/feature`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UsherSettings {
    /// Whether to add usher's devcontainer feature to the build.
    pub enabled: bool,
}

impl DevcontainerConfig {
    /// Returns true if this config uses Docker Compose rather than image/Dockerfile.
    pub fn is_compose(&self) -> bool {
        self.docker_compose_file.is_some()
    }

    /// Returns true only when cmux is Some and its status is true; an absent key returns false.
    pub fn cmux_status_enabled(&self) -> bool {
        self.cmux.as_ref().is_some_and(|c| c.status)
    }

    /// Returns true only when cmux is Some and its agent is true; an absent
    /// key returns false. Says the project asked for container agent
    /// reporting, not that the container can do it: the `cmux-agent` feature
    /// has to be installed too, which `crate::cmux::agent` probes for.
    pub fn cmux_agent_enabled(&self) -> bool {
        self.cmux.as_ref().is_some_and(|c| c.agent)
    }

    /// Returns true only when ssh_agent is Some and its relay is true; an
    /// absent key returns false. Says the project asked for the relay, and
    /// nothing more: the user's base config has to permit it
    /// ([`crate::ssh_agent::RelayConsent`]), and whether the container has a
    /// name for the host, can reach a loopback listener, and the host agent
    /// answers are further questions, decided by `crate::ssh_agent`'s own
    /// gate. Never treat this alone as "the relay is on".
    pub fn ssh_agent_relay_requested(&self) -> bool {
        self.ssh_agent.as_ref().is_some_and(|s| s.relay)
    }

    /// True only when `sshServer.enabled` is present and true.
    pub fn ssh_server_enabled(&self) -> bool {
        self.ssh_server.as_ref().is_some_and(|s| s.enabled)
    }

    /// True only when `usher.enabled` is present and true.
    pub fn usher_enabled(&self) -> bool {
        self.usher.as_ref().is_some_and(|u| u.enabled)
    }

    /// Returns the effective workspace bind-mount target inside the container,
    /// per the devcontainer spec precedence:
    ///   1. `workspaceMount.target` (after variable substitution), if set
    ///   2. `workspaceFolder`, if set
    ///   3. `/workspaces/{folder_name}` as a last-resort default
    ///
    /// `remote_user` resolves user-dependent variables like `${containerEnv:HOME}`.
    ///
    /// Only the `target=` segment of `workspaceMount` is consulted; `source=`,
    /// `type=`, and `readonly=` are ignored here because the source is the host
    /// workspace directory and the bind is always writable at this layer.
    pub fn workspace_mount_target(
        &self,
        host: &Path,
        remote_user: Option<&str>,
    ) -> Result<String, DevError> {
        Ok(self
            .declared_mount_target(host, remote_user)
            .or_else(|| self.substituted_workspace_folder(host, remote_user))
            .unwrap_or_else(|| default_container_workspace_folder(host)))
    }

    /// The `target=` of `workspaceMount` after substitution, if it names one.
    fn declared_mount_target(&self, host: &Path, remote_user: Option<&str>) -> Option<String> {
        let mount = self.workspace_mount.as_deref()?;
        parse_mount_target(&workspace_field_context(host, remote_user).substitute(mount))
    }

    fn substituted_workspace_folder(
        &self,
        host: &Path,
        remote_user: Option<&str>,
    ) -> Option<String> {
        let folder = self.workspace_folder.as_deref()?;
        Some(workspace_field_context(host, remote_user).substitute(folder))
    }

    /// The container workspace folder for `remote_user`: what
    /// `${containerWorkspaceFolder}` means and where commands run.
    /// `workspaceFolder`, else (not on Compose) the `workspaceMount` target,
    /// else `/workspaces/<basename>`.
    ///
    /// Known limit: steps before the image exists (runArgs, secrets, `compose build`)
    /// pass the declared `remoteUser`, so they agree with later steps only when
    /// one is declared or the folder has no user-dependent variable.
    pub fn container_workspace_folder(&self, host: &Path, remote_user: Option<&str>) -> String {
        self.substituted_workspace_folder(host, remote_user)
            .or_else(|| {
                (!self.is_compose())
                    .then(|| self.declared_mount_target(host, remote_user))
                    .flatten()
            })
            .unwrap_or_else(|| default_container_workspace_folder(host))
    }

    /// The substitution context for `remote_user`, whose
    /// `${containerWorkspaceFolder}` is [`Self::container_workspace_folder`].
    pub fn variable_context<'a>(
        &self,
        host: &'a Path,
        remote_user: Option<&'a str>,
    ) -> VariableContext<'a> {
        VariableContext::new(
            host,
            remote_user,
            self.container_workspace_folder(host, remote_user),
        )
    }

    /// [`Self::variable_context`] for the declared `remoteUser`. Steps that run
    /// before the image exists, or must agree with them (runArgs, secrets),
    /// can only see the declared user.
    pub fn declared_variable_context<'a>(&'a self, host: &'a Path) -> VariableContext<'a> {
        self.variable_context(host, self.remote_user.as_deref())
    }

    /// The env vars Docker Compose interpolates `${localWorkspaceFolder}` and
    /// friends from, with the folder resolved for `remote_user`.
    pub fn compose_env(
        &self,
        workspace: &Path,
        remote_user: Option<&str>,
    ) -> HashMap<String, String> {
        let workspace_source = workspace
            .canonicalize()
            .unwrap_or_else(|_| workspace.to_path_buf());
        HashMap::from([
            (
                "localWorkspaceFolder".to_string(),
                workspace_source.to_string_lossy().to_string(),
            ),
            (
                "localWorkspaceFolderBasename".to_string(),
                crate::util::workspace_folder_name(workspace),
            ),
            (
                "containerWorkspaceFolder".to_string(),
                self.container_workspace_folder(workspace, remote_user),
            ),
        ])
    }

    /// [`Self::compose_env`] for steps that run before the image exists, which
    /// can only see the declared `remoteUser`.
    pub fn compose_build_env(&self, workspace: &Path) -> HashMap<String, String> {
        self.compose_env(workspace, self.remote_user.as_deref())
    }

    /// Returns the directory commands run in inside the container: the
    /// [`Self::container_workspace_folder`].
    ///
    /// `workspaceMount` decides where the source tree is attached;
    /// `workspaceFolder` decides where work happens inside it, which may be the
    /// mount root or a subdirectory such as one project of a monorepo. When the
    /// config names no folder this is the mount destination, so a config with
    /// only a `workspaceMount` still lands in the source tree.
    pub fn workspace_folder_path(
        &self,
        host: &Path,
        remote_user: Option<&str>,
    ) -> Result<String, DevError> {
        Ok(self.container_workspace_folder(host, remote_user))
    }
}

/// Inside `workspaceFolder` and `workspaceMount`, `${containerWorkspaceFolder}`
/// would refer to itself, so there it means the default folder.
fn workspace_field_context<'a>(
    host: &'a Path,
    remote_user: Option<&'a str>,
) -> VariableContext<'a> {
    VariableContext::with_default_folder(host, remote_user)
}

/// Extracts the destination value from a Docker `--mount` string.
/// Accepts Docker's three accepted key names: `target`, `dst`, `destination`.
/// Returns `None` if no destination segment is found.
///
/// Handles comma-separated key=value pairs. Trims whitespace on both sides of
/// the `=` separator, so `"key = value"`, `"key =value"`, and `"key= value"`
/// all parse. Values containing `=` are preserved (only the first `=` is the
/// split). Segments without an `=` (bare flags like `readonly`) are skipped
/// rather than treated as parse failures. Does not attempt to handle quoted
/// values containing commas — Docker's own parser has the same limitation,
/// and devcontainer configs don't use it.
fn parse_mount_target(mount: &str) -> Option<String> {
    for segment in mount.split(',') {
        // Skip bare-flag segments (e.g. "readonly") — they have no `=` to split on.
        // Using `?` here would abort the whole function on the first flag,
        // missing any target that appears after it in the string.
        let Some((raw_key, raw_value)) = segment.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        if matches!(key, "target" | "dst" | "destination") {
            return Some(raw_value.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
mod workspace_mount_tests {
    use super::*;
    use std::path::PathBuf;

    fn cfg(workspace_folder: Option<&str>, workspace_mount: Option<&str>) -> DevcontainerConfig {
        DevcontainerConfig {
            workspace_folder: workspace_folder.map(String::from),
            workspace_mount: workspace_mount.map(String::from),
            ..make_minimal_config()
        }
    }

    fn make_minimal_config() -> DevcontainerConfig {
        DevcontainerConfig {
            name: None,
            image: Some("ubuntu:24.04".to_string()),
            build: None,
            docker_compose_file: None,
            service: None,
            workspace_folder: None,
            workspace_mount: None,
            features: None,
            forward_ports: None,
            remote_user: None,
            remote_env: None,
            container_env: None,
            mounts: None,
            volumes: None,
            run_args: None,
            on_create_command: None,
            update_content_command: None,
            post_create_command: None,
            post_start_command: None,
            post_attach_command: None,
            initialize_command: None,
            customize: None,
            caddy: None,
            update_remote_user_uid: None,
            dotfiles: None,
            cmux: None,
            ssh_agent: None,
            ssh_server: None,
            usher: None,
        }
    }

    #[test]
    fn no_config_falls_back_to_workspaces_folder() {
        let host = PathBuf::from("/home/user/my-project");
        let resolved = cfg(None, None).workspace_mount_target(&host, None).unwrap();
        assert_eq!(resolved, "/workspaces/my-project");
    }

    #[test]
    fn workspace_folder_used_when_no_mount() {
        let host = PathBuf::from("/home/user/my-project");
        let resolved = cfg(Some("/workspace"), None)
            .workspace_mount_target(&host, None)
            .unwrap();
        assert_eq!(resolved, "/workspace");
    }

    #[test]
    fn variable_context_uses_the_effective_workspace_folder() {
        let host = PathBuf::from("/home/user/my-project");
        let cases = [
            (
                Some("${localWorkspaceFolder}"),
                None,
                "/home/user/my-project",
            ),
            (None, None, "/workspaces/my-project"),
            (
                None,
                Some("source=/h,target=/srv/app,type=bind"),
                "/srv/app",
            ),
        ];
        for (folder, mount, expected) in cases {
            let config = cfg(folder, mount);
            let ctx = config.variable_context(&host, None);
            assert_eq!(ctx.substitute("${containerWorkspaceFolder}"), expected);
        }
    }

    #[test]
    fn compose_env_follows_the_workspace_folder() {
        let workspace = Path::new("/home/user/project");
        let compose = |folder: &str| -> DevcontainerConfig {
            serde_json::from_str(&format!(
                r#"{{"dockerComposeFile":"compose.yml","service":"app"{folder}}}"#
            ))
            .unwrap()
        };
        let cases = [
            (compose(""), "/workspaces/project"),
            (
                compose(r#","workspaceFolder":"${localWorkspaceFolder}""#),
                "/home/user/project",
            ),
            (
                compose(r#","workspaceMount":"source=/h,target=/src,type=bind""#),
                "/workspaces/project",
            ),
        ];
        for (config, expected) in cases {
            let env = config.compose_env(workspace, None);
            assert_eq!(env["containerWorkspaceFolder"], expected);
            assert_eq!(env["localWorkspaceFolder"], "/home/user/project");
            assert_eq!(env["localWorkspaceFolderBasename"], "project");
        }
    }

    #[test]
    fn compose_workspace_folder_ignores_workspace_mount() {
        let host = PathBuf::from("/home/user/my-project");
        let config = DevcontainerConfig {
            docker_compose_file: Some(DockerComposeFile::Single("compose.yml".into())),
            service: Some("app".into()),
            ..cfg(None, Some("source=/h,target=/src,type=bind"))
        };

        let folder = config.workspace_folder_path(&host, None).unwrap();

        assert_eq!(folder, "/workspaces/my-project");
        assert_eq!(folder, config.container_workspace_folder(&host, None));
    }

    #[test]
    fn workspace_folder_resolves_for_the_passed_user() {
        let host = PathBuf::from("/home/user/my-project");
        let folder = cfg(Some("${containerEnv:HOME}/src"), None);
        assert_eq!(
            folder.workspace_folder_path(&host, Some("vscode")).unwrap(),
            "/home/vscode/src"
        );
        let mount_only = cfg(None, Some("source=/h,target=${containerEnv:HOME}/src"));
        assert_eq!(
            mount_only
                .workspace_folder_path(&host, Some("vscode"))
                .unwrap(),
            "/home/vscode/src"
        );
        assert_eq!(
            mount_only
                .workspace_mount_target(&host, Some("vscode"))
                .unwrap(),
            "/home/vscode/src"
        );
    }

    #[test]
    fn container_workspace_folder_inside_workspace_folder_uses_the_default() {
        let host = PathBuf::from("/home/user/my-project");
        let folder = cfg(Some("${containerWorkspaceFolder}/sub"), None)
            .workspace_folder_path(&host, None)
            .unwrap();
        assert_eq!(folder, "/workspaces/my-project/sub");
        let target = cfg(
            None,
            Some("source=/h,target=${containerWorkspaceFolder}-src,type=bind"),
        )
        .workspace_mount_target(&host, None)
        .unwrap();
        assert_eq!(target, "/workspaces/my-project-src");
    }

    #[test]
    fn workspace_mount_target_wins() {
        let host = PathBuf::from("/home/user/my-project");
        let mount = "source=/host,target=/container/work,type=bind";
        let resolved = cfg(Some("/workspace"), Some(mount))
            .workspace_mount_target(&host, None)
            .unwrap();
        assert_eq!(resolved, "/container/work");
    }

    #[test]
    fn workspace_mount_alone() {
        let host = PathBuf::from("/home/user/my-project");
        let mount = "source=/host,target=/srv/app,type=bind";
        let resolved = cfg(None, Some(mount))
            .workspace_mount_target(&host, None)
            .unwrap();
        assert_eq!(resolved, "/srv/app");
    }

    /// The mount decides where the source tree lands; the folder decides where
    /// commands run. A monorepo config points `workspaceFolder` at one project
    /// inside the mount, and that subdirectory — not the mount root — is the
    /// working directory.
    #[test]
    fn workspace_folder_selects_a_subdirectory_of_the_mount() {
        let host = PathBuf::from("/home/user/monorepo");
        let mount = "source=/home/user/monorepo,target=/srv/app,type=bind";
        let config = cfg(Some("/srv/app/packages/api"), Some(mount));

        assert_eq!(
            config.workspace_mount_target(&host, None).unwrap(),
            "/srv/app",
            "the bind mount still lands at the mount target"
        );
        assert_eq!(
            config.workspace_folder_path(&host, None).unwrap(),
            "/srv/app/packages/api",
            "commands must run in the configured workspace folder"
        );
    }

    /// With a `workspaceMount` but no `workspaceFolder`, work happens at the
    /// mount root — the folder defaults to where the source tree was attached.
    #[test]
    fn workspace_folder_defaults_to_the_mount_target() {
        let host = PathBuf::from("/home/user/my-project");
        let mount = "source=/home/user/my-project,target=/srv/app,type=bind";
        let resolved = cfg(None, Some(mount))
            .workspace_folder_path(&host, None)
            .unwrap();
        assert_eq!(resolved, "/srv/app");
    }

    /// With neither field, both the mount and the folder are the conventional
    /// `/workspaces/{name}`.
    #[test]
    fn workspace_folder_defaults_to_the_conventional_path() {
        let host = PathBuf::from("/home/user/my-project");
        let config = cfg(None, None);
        assert_eq!(
            config.workspace_folder_path(&host, None).unwrap(),
            "/workspaces/my-project"
        );
        assert_eq!(
            config.workspace_folder_path(&host, None).unwrap(),
            config.workspace_mount_target(&host, None).unwrap()
        );
    }

    /// A `workspaceFolder` alone is honoured even though no mount names it.
    #[test]
    fn workspace_folder_alone_is_the_working_directory() {
        let host = PathBuf::from("/home/user/my-project");
        let resolved = cfg(Some("/workspace"), None)
            .workspace_folder_path(&host, None)
            .unwrap();
        assert_eq!(resolved, "/workspace");
    }

    #[test]
    fn workspace_mount_with_local_workspace_folder_var() {
        let host = PathBuf::from("/home/user/my-project");
        let mount = "source=${localWorkspaceFolder},target=/workspace,type=bind";
        let resolved = cfg(None, Some(mount))
            .workspace_mount_target(&host, None)
            .unwrap();
        // We don't assert the substituted source (the host canonicalize happens
        // in the caller), only that the target was extracted and the source
        // var was substituted without erroring. The target here is /workspace.
        assert_eq!(resolved, "/workspace");
    }

    #[test]
    fn workspace_mount_without_target_falls_through_to_folder() {
        // A mount string with no target= segment should not crash; we fall
        // back to workspaceFolder, then to the default.
        let host = PathBuf::from("/home/user/my-project");
        let mount = "type=bind,readonly";
        let resolved = cfg(Some("/workspace"), Some(mount))
            .workspace_mount_target(&host, None)
            .unwrap();
        assert_eq!(resolved, "/workspace");
    }

    #[test]
    fn workspace_mount_without_target_and_no_folder_falls_back_to_default() {
        let host = PathBuf::from("/home/user/my-project");
        let mount = "type=bind,readonly";
        let resolved = cfg(None, Some(mount))
            .workspace_mount_target(&host, None)
            .unwrap();
        assert_eq!(resolved, "/workspaces/my-project");
    }

    #[test]
    fn workspace_mount_accepts_dst_alias() {
        // Docker's --mount flag also accepts dst= as a synonym for target=.
        let host = PathBuf::from("/home/user/my-project");
        let mount = "source=/host,dst=/srv/dst,type=bind";
        let resolved = cfg(None, Some(mount))
            .workspace_mount_target(&host, None)
            .unwrap();
        assert_eq!(resolved, "/srv/dst");
    }

    #[test]
    fn workspace_mount_accepts_destination_alias() {
        // Docker's --mount flag also accepts destination= as a synonym for target=.
        let host = PathBuf::from("/home/user/my-project");
        let mount = "source=/host,destination=/srv/dest,type=bind";
        let resolved = cfg(None, Some(mount))
            .workspace_mount_target(&host, None)
            .unwrap();
        assert_eq!(resolved, "/srv/dest");
    }

    #[test]
    fn parse_mount_target_handles_spaces_around_equals() {
        // The parser trims whitespace on both sides of the `=` separator, so
        // all of these forms are accepted.
        assert_eq!(
            parse_mount_target("source=/host, target=/x,type=bind"),
            Some("/x".to_string()),
        );
        assert_eq!(
            parse_mount_target("source=/host, target = /y,type=bind"),
            Some("/y".to_string()),
        );
        assert_eq!(
            parse_mount_target("source=/host, target =/z,type=bind"),
            Some("/z".to_string()),
        );
        assert_eq!(
            parse_mount_target("source=/host, target =/w ,type=bind"),
            Some("/w".to_string()),
        );
        assert_eq!(parse_mount_target("type=bind,readonly"), None);
        // Keys other than target/dst/destination are not destinations.
        assert_eq!(parse_mount_target("source=/host,readonly"), None);
    }

    #[test]
    fn parse_mount_target_skips_bare_flag_segments() {
        // Bare-flag segments (no `=`, e.g. `readonly`) must not abort the loop.
        // They are skipped so any target after them is still found.
        assert_eq!(
            parse_mount_target("readonly,target=/work,type=bind"),
            Some("/work".to_string()),
        );
        assert_eq!(
            parse_mount_target("type=bind,readonly,target=/srv"),
            Some("/srv".to_string()),
        );
        assert_eq!(parse_mount_target("readonly"), None,);
    }

    #[test]
    fn workspace_mount_substitutes_user_dependent_vars() {
        // ${containerEnv:HOME} must resolve against the effective remote
        // user's container env, not the host.
        let host = PathBuf::from("/home/user/my-project");
        let mut config = cfg(
            None,
            Some("source=/host,target=${containerEnv:HOME}/work,type=bind"),
        );
        config.remote_user = Some("dev".to_string());
        config.container_env = Some(std::collections::HashMap::from([(
            "HOME".to_string(),
            "/home/dev".to_string(),
        )]));
        let resolved = config.workspace_mount_target(&host, Some("dev")).unwrap();
        assert_eq!(resolved, "/home/dev/work");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::devcontainer::jsonc::parse_jsonc;
    use std::path::PathBuf;

    fn parse(json: &str) -> DevcontainerConfig {
        parse_jsonc(json).expect("json should parse")
    }

    #[test]
    fn object_mount_deserializes_into_config() {
        let config = parse(
            r#"{
            "name": "test1",
            "image": "alpine:latest",
            "mounts": [
                { "source": "./", "target": "/workspace", "type": "bind" }
            ]
        }"#,
        );
        let mounts = config.mounts.expect("mounts field is present");
        assert_eq!(mounts.len(), 1);
        // Confirm it resolved to MountSpec::Object, not a plain string.
        let src = matches!(&mounts[0], MountSpec::Object(o) if o.source.as_deref() == Some("./"));
        assert!(src, "expected MountSpec::Object with source=./")
    }

    #[test]
    fn string_mount_still_deserializes() {
        let config = parse(
            r#"{
            "name": "test2",
            "image": "alpine:latest",
            "mounts": ["${localEnv:HOME}/.config:/home/vscode/.config:ro"]
        }"#,
        );
        let mounts = config.mounts.expect("mounts field is present");
        assert_eq!(mounts.len(), 1);
        assert!(matches!(&mounts[0], MountSpec::Plain(_)))
    }

    #[test]
    fn mixed_string_and_object_array_deserializes() {
        let config = parse(
            r#"{
            "name": "mixed",
            "image": "alpine:latest",
            "mounts": [
                "${localEnv:HOME}/.config:/home/vscode/.config:ro",
                { "source": "./src", "target": "/workspace/src", "type": "bind" }
            ]
        }"#,
        );
        let mounts = config.mounts.expect("mounts field is present");
        assert_eq!(mounts.len(), 2);
        assert!(matches!(&mounts[0], MountSpec::Plain(_)));
        assert!(matches!(&mounts[1], MountSpec::Object(_)))
    }

    #[test]
    fn object_mount_with_readonly_and_consistency_emits_long_form_string() {
        let ws = PathBuf::from("/home/user/project");
        let spec = MountSpec::Object(MountObject {
            source: Some("./logs".into()),
            target: Some("${localEnv:HOME}/logs".into()),
            r#type: Some("bind".into()),
            readonly: Some(true),
            consistency: Some("fuzzy".into()),
        });
        let emitted = spec
            .substitute_and_emit(&VariableContext::with_default_folder(&ws, Some("root")))
            .expect("should emit a long-form string");
        // `${localEnv:HOME}` is the host env's HOME, not the container user's.
        assert!(
            emitted.starts_with("source=./logs,target=")
                && emitted.ends_with(",type=bind,readonly=true")
        );
        assert!(emitted.contains("type=bind") && emitted.contains("readonly=true"));
    }

    #[test]
    fn object_mount_without_type_defaults_to_bind() {
        let ws = PathBuf::from("/home/user/project");
        let spec = MountSpec::Object(MountObject {
            source: Some("./".into()),
            target: Some("/workspace".into()),
            r#type: None,
            readonly: Some(false),
            consistency: None,
        });
        let emitted = spec
            .substitute_and_emit(&VariableContext::with_default_folder(&ws, None))
            .expect("should emit");
        assert!(emitted.contains("type=bind"));
    }

    #[test]
    fn object_mount_without_source_or_target_emits_none() {
        let ws = PathBuf::from("/home/user/project");
        let spec = MountSpec::Object(MountObject {
            source: None,
            target: Some("/workspace".into()),
            r#type: Some("tmpfs".into()),
            readonly: None,
            consistency: None,
        });
        assert!(
            spec.substitute_and_emit(&VariableContext::with_default_folder(&ws, None))
                .is_none()
        );
    }

    #[test]
    fn object_mount_target_follows_the_container_workspace_folder() {
        let ws = PathBuf::from("/home/user/project");
        let spec = MountSpec::Object(MountObject {
            source: Some("deps".into()),
            target: Some("${containerWorkspaceFolder}/node_modules".into()),
            r#type: Some("volume".into()),
            readonly: None,
            consistency: None,
        });
        let ctx = VariableContext::new(&ws, None, "/Users/me/p".to_string());
        let emitted = spec.substitute_and_emit(&ctx).unwrap();
        assert!(
            emitted.contains("target=/Users/me/p/node_modules"),
            "{emitted}"
        );
    }

    #[test]
    fn object_mount_substitutes_container_env_variable() {
        let ws = PathBuf::from("/home/user/project");
        let spec = MountSpec::Object(MountObject {
            source: Some("${containerEnv:HOME}/.config".into()),
            target: Some("${containerEnv:HOME}/.config".into()),
            r#type: Some("bind".into()),
            readonly: Some(false),
            consistency: None,
        });
        let emitted = spec
            .substitute_and_emit(&VariableContext::with_default_folder(&ws, Some("vscode")))
            .expect("should emit a long-form string");
        // containerEnv:HOME expands to /home/<user> for a non-root user.
        assert!(emitted.contains(
            "source=/home/vscode/.config,target=/home/vscode/.config,type=bind,readonly=false"
        ));
    }

    #[test]
    fn object_mount_with_unknown_extra_fields_emits_long_form_string() {
        // Extra unknown fields should be tolerated by #[serde(untagged)]'s Object branch.
        // The object struct only has known fields; unknown fields are ignored by serde
        // by default, so this parse should be fine end-to-end.
        let config = parse(
            r#"{
            "name": "extras",
            "image": "alpine:latest",
            "mounts": [
                {
                    "source": "./",
                    "target": "/workspace",
                    "type": "bind",
                    "consistency": "fuzzy",
                    "extendedAttribute": true
                }
            ]
        }"#,
        );
        let mounts = config.mounts.expect("mounts field is present");
        assert_eq!(mounts.len(), 1);
        assert!(matches!(&mounts[0], MountSpec::Object(o) if o.source.as_deref() == Some("./")));

        // Prove the mount actually emits the expected long-form string.
        let ws = PathBuf::from("/home/user/project");
        let emitted = mounts[0]
            .substitute_and_emit(&VariableContext::with_default_folder(&ws, None))
            .expect("should emit a long-form string");
        assert_eq!(
            emitted,
            "source=./,target=/workspace,type=bind,readonly=false"
        );
    }

    #[test]
    fn cmux_parses_both_flags() {
        let config = parse(r#"{"cmux": {"status": true, "agent": true}}"#);
        assert!(config.cmux.is_some());
        let cmux = config.cmux.unwrap();
        assert!(cmux.status);
        assert!(cmux.agent);
    }

    #[test]
    fn cmux_missing_sub_key_defaults_to_false() {
        let config = parse(r#"{"cmux": {"status": true}}"#);
        assert!(config.cmux.is_some());
        let cmux = config.cmux.unwrap();
        assert!(cmux.status);
        assert!(!cmux.agent);
    }

    #[test]
    fn absent_cmux_is_none() {
        let config = parse(r#"{"image": "alpine:latest"}"#);
        assert!(config.cmux.is_none());
    }

    #[test]
    fn cmux_status_enabled_requires_present_true() {
        let config1 = parse(r#"{"image": "alpine:latest"}"#);
        assert!(!config1.cmux_status_enabled());

        let config2 = parse(r#"{"cmux": {"status": false}}"#);
        assert!(!config2.cmux_status_enabled());

        let config3 = parse(r#"{"cmux": {"status": true}}"#);
        assert!(config3.cmux_status_enabled());
    }

    /// The two sub-keys gate different things, so turning one on must not
    /// answer for the other.
    #[test]
    fn cmux_agent_enabled_requires_present_true() {
        let config1 = parse(r#"{"image": "alpine:latest"}"#);
        assert!(!config1.cmux_agent_enabled());

        let config2 = parse(r#"{"cmux": {"agent": false}}"#);
        assert!(!config2.cmux_agent_enabled());

        let config3 = parse(r#"{"cmux": {"status": true}}"#);
        assert!(!config3.cmux_agent_enabled());

        let config4 = parse(r#"{"cmux": {"agent": true}}"#);
        assert!(config4.cmux_agent_enabled());
        assert!(!config4.cmux_status_enabled());
    }

    #[test]
    fn ssh_agent_parses_the_relay_flag() {
        let config = parse(r#"{"sshAgent": {"relay": true}}"#);
        assert!(config.ssh_agent.is_some());
        assert!(config.ssh_agent.unwrap().relay);
    }

    /// The key is a request, not capability: an absent key and an explicit
    /// `false` both mean off, same as `cmux_agent_enabled_requires_present_true`.
    #[test]
    fn ssh_agent_relay_requested_requires_present_true() {
        let config1 = parse(r#"{"image": "alpine:latest"}"#);
        assert!(!config1.ssh_agent_relay_requested());

        let config2 = parse(r#"{"sshAgent": {"relay": false}}"#);
        assert!(!config2.ssh_agent_relay_requested());

        let config3 = parse(r#"{"sshAgent": {"relay": true}}"#);
        assert!(config3.ssh_agent_relay_requested());
    }

    #[test]
    fn ssh_server_parses_the_enabled_flag() {
        let config = parse(r#"{"sshServer": {"enabled": true}}"#);
        assert!(config.ssh_server.unwrap().enabled);
    }

    #[test]
    fn ssh_server_enabled_requires_present_true() {
        for json in [
            r#"{"image": "alpine:latest"}"#,
            r#"{"sshServer": {}}"#,
            r#"{"sshServer": {"enabled": false}}"#,
        ] {
            assert!(!parse(json).ssh_server_enabled(), "{json} turned it on");
        }
        assert!(parse(r#"{"sshServer": {"enabled": true}}"#).ssh_server_enabled());
    }

    #[test]
    fn usher_parses_the_enabled_flag() {
        let config = parse(r#"{"usher": {"enabled": true}}"#);
        assert!(config.usher.unwrap().enabled);
    }

    #[test]
    fn usher_enabled_requires_present_true() {
        for json in [
            r#"{"image": "alpine:latest"}"#,
            r#"{"usher": {}}"#,
            r#"{"usher": {"enabled": false}}"#,
        ] {
            assert!(!parse(json).usher_enabled(), "{json} turned it on");
        }
        assert!(parse(r#"{"usher": {"enabled": true}}"#).usher_enabled());
    }
}
