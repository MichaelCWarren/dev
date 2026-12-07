use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "dev", about = "Devcontainer management CLI", version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,

    /// Override workspace directory (default: current directory)
    #[arg(long, global = true)]
    pub workspace: Option<PathBuf>,

    /// Override container runtime
    #[arg(long, global = true, value_parser = ["docker", "podman", "apple"])]
    pub runtime: Option<String>,

    /// Increase verbosity (-v, -vv, -vvv)
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Create a minimal .devcontainer/ with Dockerfile
    Init,

    /// Create .devcontainer/ from a template
    New {
        /// Template ID to use
        #[arg(long)]
        template: Option<String>,

        /// Template options as key=val pairs
        #[arg(long, value_delimiter = ',')]
        options: Vec<String>,
    },

    /// Build the devcontainer image
    Build {
        /// Tag for the built image
        #[arg(long)]
        tag: Option<String>,

        /// Don't use cache when building
        #[arg(long)]
        no_cache: bool,

        /// Error if lockfile is missing or features don't match it
        #[arg(long)]
        frozen_lockfile: bool,

        /// Use BuildKit-optimized feature installation
        #[arg(long)]
        buildkit: bool,

        /// Default policy for updating the remote user's UID/GID to match the host
        #[arg(long, value_parser = ["never", "on", "off"], default_value = "on")]
        update_remote_user_uid_default: String,

        /// Do not apply ~/.dev/base/devcontainer.json for this run
        #[arg(long)]
        no_base: bool,
    },

    /// Start devcontainer for current directory
    Up {
        /// Rebuild container even if it exists
        #[arg(long)]
        rebuild: bool,

        /// Don't use cache when building
        #[arg(long)]
        no_cache: bool,

        /// Error if lockfile is missing or features don't match it
        #[arg(long)]
        frozen_lockfile: bool,

        /// Use BuildKit-optimized feature installation
        #[arg(long)]
        buildkit: bool,

        /// Default policy for updating the remote user's UID/GID to match the host
        #[arg(long, value_parser = ["never", "on", "off"], default_value = "on")]
        update_remote_user_uid_default: String,

        /// Override forwarded ports (host:container or just port for same on both)
        #[arg(long = "ports", value_delimiter = ',')]
        port_overrides: Vec<String>,

        /// JSON file of literal secret values, applied like `remoteEnv`
        #[arg(long = "secrets-file", value_name = "PATH")]
        secrets_file: Option<PathBuf>,

        /// Do not apply ~/.dev/base/devcontainer.json for this run
        #[arg(long)]
        no_base: bool,

        /// Read secret references from this file instead of the secrets.json beside the config
        #[arg(long, value_name = "PATH")]
        secrets: Option<PathBuf>,
    },

    /// Stop (optionally remove) container
    Down {
        /// Remove container after stopping
        #[arg(long)]
        remove: bool,
    },

    /// Run a command in the container
    Exec {
        /// User to run command as
        #[arg(short = 'u', long)]
        user: Option<String>,

        /// Forward this process's stdin to the command, which otherwise reads EOF
        #[arg(short = 'i', long)]
        interactive: bool,

        /// Allocate a TTY (needs -i)
        #[arg(short = 't', long)]
        tty: bool,

        /// Command to run
        #[arg(required = true, trailing_var_arg = true)]
        cmd: Vec<String>,
    },

    /// Open an interactive shell in the container
    Shell {
        /// Shell path to use
        #[arg(long)]
        shell: Option<String>,
    },

    /// Browse available templates and features
    List {
        /// What to list: templates or features
        #[arg(value_parser = ["templates", "features"])]
        kind: String,

        /// Search query
        #[arg(short = 'q', long)]
        query: Option<String>,

        /// Output as JSON
        #[arg(long)]
        json: bool,

        /// Force refresh of cached data
        #[arg(long)]
        refresh: bool,
    },

    /// Show container logs and persisted lifecycle-hook output
    Logs {
        /// Show only the persisted lifecycle-hook log (works without a runtime)
        #[arg(long)]
        hooks: bool,

        /// Follow container log output
        #[arg(short = 'f', long, conflicts_with = "hooks")]
        follow: bool,

        /// Show only the last N lines of container logs
        #[arg(long, value_name = "N")]
        tail: Option<u32>,
    },

    /// Show container state for current directory
    Status {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },

    /// View or modify devcontainer configuration
    Config {
        #[command(subcommand)]
        action: Option<ConfigAction>,
    },

    /// Manage global devcontainer templates
    Global {
        #[command(subcommand)]
        action: GlobalAction,
    },

    /// Manage base devcontainer configuration
    Base {
        #[command(subcommand)]
        action: BaseAction,
    },

    /// Forward a local port to a port inside the container
    Forward {
        /// Port: PORT or HOST_PORT:CONTAINER_PORT
        port: String,

        /// Custom hostname for the .test domain (e.g. admin.myapp.test)
        #[arg(long)]
        name: Option<String>,

        /// Keepalive setting for Caddy reverse_proxy (e.g. "4s", "30s", "off")
        #[arg(long)]
        keepalive: Option<String>,

        /// Run in background and write PID file
        #[arg(short, long)]
        daemon: bool,

        /// Stop a running forwarder for the given port
        #[arg(long)]
        stop: bool,

        /// List active forwarders for this workspace
        #[arg(long, conflicts_with_all = ["daemon", "stop"])]
        list: bool,
    },

    /// Remove superseded derived feature images for this workspace
    Prune {
        /// Show what would be removed without removing anything
        #[arg(long)]
        dry_run: bool,
    },

    /// Open VS Code attached to the running devcontainer
    Open {
        /// Use VS Code Insiders
        #[arg(long)]
        insiders: bool,
    },

    /// VS Code integration
    Vscode {
        #[command(subcommand)]
        action: VscodeAction,
    },

    /// Open an ssh session to the container through its alias
    Ssh {
        /// Command to run instead of a login shell, after `--`
        #[arg(last = true)]
        cmd: Vec<String>,
    },

    /// Internal: the ProxyCommand behind a workspace's ssh alias. Hidden
    /// because only ssh invokes it. It finds the running container and never
    /// starts one.
    #[command(hide = true)]
    SshProxy {
        /// The workspace this alias belongs to, hashed: it names the files
        /// under `~/.dev/ssh/`.
        #[arg(long)]
        workspace_hash: String,
    },

    /// Internal: the SSH agent relay daemon, spawned by `dev up`. Hidden
    /// because nothing invokes it directly — the token that gates
    /// connections travels through its environment, never argv, and the
    /// listener arrives on stdin already bound.
    #[command(hide = true)]
    SshAgentRelay {
        /// The workspace this relay belongs to, hashed: it names the lock
        /// and state files under `~/.dev/ssh-relay/`.
        #[arg(long)]
        workspace_hash: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum VscodeAction {
    /// Re-link a legacy user-scoped devcontainer.json for VS Code
    Repair,
}

#[derive(Subcommand, Debug)]
pub enum GlobalAction {
    /// Create a new global template
    New {
        /// Template ID to use
        #[arg(long)]
        template: Option<String>,

        /// Name for the global template
        #[arg(long)]
        name: Option<String>,
    },

    /// List saved global templates
    List,

    /// Open a global template config in $EDITOR
    Edit {
        /// Name of the global template
        name: String,
    },

    /// Remove a global template
    Remove {
        /// Name of the global template
        name: String,
    },

    /// View or modify a global template's configuration
    Config {
        /// Name of the global template
        name: String,

        #[command(subcommand)]
        action: Option<ConfigAction>,
    },
}

#[derive(Subcommand, Debug)]
pub enum BaseAction {
    /// Interactively create base config with feature selection
    New,

    /// Open base config in $EDITOR
    Edit,

    /// View or modify base configuration
    Config {
        #[command(subcommand)]
        action: Option<ConfigAction>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum ConfigAction {
    /// Set a configuration property
    Set {
        /// Property name (e.g. image, remoteUser, postCreateCommand)
        property: String,
        /// Value to set
        value: String,
    },

    /// Remove a configuration property
    Unset {
        /// Property name to remove
        property: String,
    },

    /// Add a value to an array or map property
    Add {
        /// Property name (e.g. features, forwardPorts, remoteEnv, mounts)
        property: String,
        /// Value to add (OCI ref, port number, KEY=VALUE, or mount string)
        value: String,
    },

    /// Remove a value from an array or map property
    Remove {
        /// Property name (e.g. features, forwardPorts, remoteEnv, mounts)
        property: String,
        /// Value to remove
        value: String,
    },

    /// Show current configuration summary
    List,

    /// Show the effective config and which layer each value came from
    Explain {
        /// Output as JSON
        #[arg(long)]
        json: bool,

        /// Do not apply ~/.dev/base/devcontainer.json
        #[arg(long)]
        no_base: bool,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_takes_its_command_after_a_double_dash() {
        let cli = Cli::try_parse_from(["dev", "ssh", "--", "ls", "-la"]).unwrap();
        let Command::Ssh { cmd } = cli.command else {
            panic!("expected ssh");
        };
        assert_eq!(cmd, ["ls", "-la"]);
        assert!(Cli::try_parse_from(["dev", "ssh", "ls"]).is_err());

        let cli = Cli::try_parse_from(["dev", "ssh-proxy", "--workspace-hash", "0123456789abcdef"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Command::SshProxy { workspace_hash } if workspace_hash == "0123456789abcdef"
        ));
    }

    /// `(user, interactive, tty, cmd)` of a `dev exec` command line.
    fn parsed_exec(args: &[&str]) -> (Option<String>, bool, bool, Vec<String>) {
        let Command::Exec {
            user,
            interactive,
            tty,
            cmd,
            ..
        } = Cli::try_parse_from(args).unwrap().command
        else {
            panic!("expected exec");
        };
        (user, interactive, tty, cmd)
    }

    #[test]
    fn exec_takes_dash_i_before_the_command_and_leaves_later_flags_to_it() {
        assert_eq!(
            parsed_exec(&["dev", "exec", "-i", "cat"]),
            (None, true, false, vec!["cat".to_string()])
        );
        assert_eq!(
            parsed_exec(&["dev", "exec", "python", "-i"]),
            (
                None,
                false,
                false,
                vec!["python".to_string(), "-i".to_string()]
            )
        );
        assert_eq!(
            parsed_exec(&["dev", "exec", "-u", "root", "-i", "--", "ls", "-la"]),
            (
                Some("root".to_string()),
                true,
                false,
                vec!["ls".to_string(), "-la".to_string()]
            )
        );
        assert_eq!(
            parsed_exec(&["dev", "exec", "cat"]),
            (None, false, false, vec!["cat".to_string()])
        );
    }

    #[test]
    fn exec_takes_combined_and_separate_tty_flags() {
        let bash = vec!["bash".to_string()];
        assert_eq!(
            parsed_exec(&["dev", "exec", "-it", "--", "bash"]),
            (None, true, true, bash.clone())
        );
        assert_eq!(
            parsed_exec(&["dev", "exec", "-i", "-t", "--", "bash"]),
            (None, true, true, bash.clone())
        );
        assert_eq!(
            parsed_exec(&["dev", "exec", "-t", "--", "bash"]),
            (None, false, true, bash)
        );
    }

    fn parsed_runtime(args: &[&str]) -> Option<String> {
        Cli::try_parse_from(args).unwrap().runtime
    }

    #[test]
    fn runtime_override_parses_before_and_after_runtime_consuming_commands() {
        for command in [
            vec!["dev", "--runtime", "apple", "build"],
            vec!["dev", "build", "--runtime", "apple"],
            vec!["dev", "--runtime", "apple", "up"],
            vec!["dev", "up", "--runtime", "apple"],
            vec!["dev", "--runtime", "apple", "down"],
            vec!["dev", "down", "--runtime", "apple"],
            vec!["dev", "--runtime", "apple", "exec", "true"],
            vec!["dev", "exec", "--runtime", "apple", "true"],
            vec!["dev", "--runtime", "apple", "forward", "8080"],
            vec!["dev", "forward", "--runtime", "apple", "8080"],
            vec!["dev", "--runtime", "apple", "shell"],
            vec!["dev", "shell", "--runtime", "apple"],
            vec!["dev", "--runtime", "apple", "open"],
            vec!["dev", "open", "--runtime", "apple"],
            vec!["dev", "--runtime", "apple", "status"],
            vec!["dev", "status", "--runtime", "apple"],
            vec!["dev", "--runtime", "apple", "logs"],
            vec!["dev", "logs", "--runtime", "apple"],
            vec!["dev", "--runtime", "apple", "prune"],
            vec!["dev", "prune", "--runtime", "apple"],
        ] {
            assert_eq!(
                parsed_runtime(&command),
                Some("apple".to_string()),
                "{command:?}"
            );
        }
    }

    #[test]
    fn config_explain_parses_with_its_flags() {
        let cli = Cli::try_parse_from(["dev", "config", "explain", "--json", "--no-base"]).unwrap();
        match cli.command {
            Command::Config {
                action: Some(ConfigAction::Explain { json, no_base }),
            } => {
                assert!(json);
                assert!(no_base);
            }
            other => panic!("expected config explain, parsed {other:?}"),
        }
    }

    #[test]
    fn unsupported_cli_runtime_values_are_rejected_before_selection() {
        let err = Cli::try_parse_from(["dev", "--runtime", "containerd", "status"]).unwrap_err();
        let message = err.to_string();

        assert!(message.contains("containerd"), "{message}");
        assert!(message.contains("docker"), "{message}");
        assert!(message.contains("podman"), "{message}");
        assert!(message.contains("apple"), "{message}");
    }
}
