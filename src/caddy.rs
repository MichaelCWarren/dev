use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::util::paths::{DevHome, dev_home};
use crate::util::process::wait_bounded;

const TLD: &str = "test";

/// How long to wait for `caddy start` to hand back control before giving up.
///
/// `caddy start` bounds itself with a pingback handshake, so this only fires if
/// Caddy is wedged. It exists so a stuck Caddy can never block `dev` outright.
const START_TIMEOUT: Duration = Duration::from_secs(15);

/// Root dir for dev-managed Caddy config: `~/.dev/caddy/`
fn caddy_dir() -> PathBuf {
    dev_home().join("caddy")
}

/// Main Caddyfile that imports all fragments: `~/.dev/caddy/Caddyfile`
fn caddyfile_path() -> PathBuf {
    caddy_dir().join("Caddyfile")
}

/// Where the detached Caddy daemon's output goes: `~/.dev/caddy/caddy.log`
fn caddy_log_path() -> PathBuf {
    caddy_dir().join("caddy.log")
}

/// Per-project fragment: `~/.dev/caddy/sites/<app_name>.caddy`
fn site_config_path(app_name: &str) -> PathBuf {
    caddy_dir().join("sites").join(format!("{app_name}.caddy"))
}

/// Derive a DNS-safe hostname from a workspace path.
/// Uses the folder name, lowercased, non-alphanumeric chars replaced by dashes.
pub(crate) fn app_name_from_workspace(workspace: &Path) -> String {
    let dirname = workspace
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "app".to_string());

    dirname
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

/// Turn a configured name into a full `.test` hostname.
///
/// Accepts either a bare name (`chuckos` → `chuckos.test`) or a subdomain
/// (`api.chuckos` → `api.chuckos.test`), and leaves an already-qualified name
/// alone. Lowercased, because Caddy matches site addresses literally and a
/// capitalised host in the config would never be hit by a browser.
pub fn qualify_hostname(name: &str) -> String {
    let name = name.trim().trim_matches('.').to_lowercase();
    if name.ends_with(&format!(".{TLD}")) {
        name
    } else {
        format!("{name}.{TLD}")
    }
}

/// A single port→hostname mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteEntry {
    pub hostname: String,
    pub host_port: u16,
}

/// A port with an optional custom hostname override.
#[derive(Debug, Clone)]
pub struct PortEntry {
    pub port: u16,
    pub custom_name: Option<String>,
    pub keepalive: Option<String>,
}

/// The Caddy config fragment for a project, and the routes it declares.
///
/// Each forwarded port gets its own subdomain:
///   - First port:  `myapp.test` → `127.0.0.1:3000`
///   - Extra ports: `myapp-8080.test` → `127.0.0.1:8080`
///   - Custom name: `admin.myapp.test` → `127.0.0.1:8080` (via --name)
fn site_config(app_name: &str, ports: &[PortEntry]) -> (String, Vec<SiteEntry>) {
    let mut entries = Vec::new();
    let mut config = String::new();

    for (i, entry) in ports.iter().enumerate() {
        let hostname = if let Some(ref name) = entry.custom_name {
            name.clone()
        } else if i == 0 {
            format!("{app_name}.{TLD}")
        } else {
            format!("{app_name}-{}.{TLD}", entry.port)
        };

        let proxy_block = match &entry.keepalive {
            Some(k) => format!(
                "    {PROXY_PREFIX}{} {{\n        transport http {{\n            keepalive {}\n        }}\n    }}\n",
                entry.port, k
            ),
            None => format!("    {PROXY_PREFIX}{}\n", entry.port),
        };
        config.push_str(&format!(
            "{hostname} {{\n    tls internal\n{proxy_block}}}\n\n"
        ));

        entries.push(SiteEntry {
            hostname,
            host_port: entry.port,
        });
    }

    (config, entries)
}

/// How every route in a fragment names its upstream.
const PROXY_PREFIX: &str = "reverse_proxy 127.0.0.1:";

/// Read back the routes in a fragment [`site_config`] wrote. A site block
/// opens at column 0; its upstream port is on the first `reverse_proxy` line.
fn parse_site_config(config: &str) -> Vec<SiteEntry> {
    let mut entries = Vec::new();
    let mut hostname = None;
    for line in config.lines() {
        if !line.starts_with(char::is_whitespace)
            && let Some(site) = line.strip_suffix(" {")
        {
            hostname = Some(site.to_string());
        } else if let Some(upstream) = line.trim_start().strip_prefix(PROXY_PREFIX)
            && let Ok(host_port) = upstream.trim_end_matches(" {").parse()
            && let Some(hostname) = hostname.take()
        {
            entries.push(SiteEntry {
                hostname,
                host_port,
            });
        }
    }
    entries
}

/// Write the Caddy config fragment for a project.
fn write_site_config(app_name: &str, ports: &[PortEntry]) -> anyhow::Result<Vec<SiteEntry>> {
    let sites_dir = caddy_dir().join("sites");
    std::fs::create_dir_all(&sites_dir)?;
    let (config, entries) = site_config(app_name, ports);
    std::fs::write(site_config_path(app_name), &config)?;
    Ok(entries)
}

/// The `.test` routes Caddy was last told to serve for this workspace. A
/// workspace with no fragment has none: nothing is forwarded, or `dev down`
/// took them away.
pub(crate) fn registered_routes_in(
    home: &DevHome,
    workspace: &Path,
) -> std::io::Result<Vec<SiteEntry>> {
    let path = home
        .caddy_sites_dir()
        .join(format!("{}.caddy", app_name_from_workspace(workspace)));
    match std::fs::read_to_string(path) {
        Ok(config) => Ok(parse_site_config(&config)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Remove a project's Caddy config fragment.
fn remove_site_config(app_name: &str) -> anyhow::Result<()> {
    let path = site_config_path(app_name);
    if path.exists() {
        std::fs::remove_file(&path)?;
    }
    Ok(())
}

/// Write the root Caddyfile that imports all site fragments (idempotent).
fn ensure_root_caddyfile() -> anyhow::Result<()> {
    ensure_root_caddyfile_in(&caddy_dir())
}

/// Writes the root Caddyfile into `dir` if it is missing, and upgrades one that still holds
/// exactly what an older `dev` wrote. Anything else is a hand edit and is left alone.
fn ensure_root_caddyfile_in(dir: &Path) -> anyhow::Result<()> {
    let path = dir.join("Caddyfile");
    match std::fs::read_to_string(&path) {
        Ok(existing) if existing != legacy_root_caddyfile(dir) => return Ok(()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir.join("sites"))?;
        }
        Err(e) => return Err(e.into()),
    }
    std::fs::write(&path, root_caddyfile(dir))?;
    Ok(())
}

/// The root Caddyfile: quiet admin logging, then every site fragment.
///
/// `exclude admin.api` drops the info line Caddy logs for every admin request. Anything that
/// polls the admin API (DevPM checks it every 10 seconds) otherwise fills `caddy.log` with
/// "received request" lines: 8 MB in three days, and unbounded once Caddy runs under a
/// LaunchAgent instead of being restarted, and its log truncated, by each `caddy start`.
fn root_caddyfile(dir: &Path) -> String {
    format!(
        "# Managed by dev CLI — do not edit manually\n{{\n\tlog default {{\n\t\texclude admin.api\n\t}}\n}}\nimport {}/sites/*.caddy\n",
        dir.display()
    )
}

/// What `dev` wrote before `root_caddyfile` quieted the admin log.
fn legacy_root_caddyfile(dir: &Path) -> String {
    format!(
        "# Managed by dev CLI — do not edit manually\nimport {}/sites/*.caddy\n",
        dir.display()
    )
}

/// Signal Caddy to reload. Best-effort — prints hints if Caddy isn't available.
///
/// A missing Caddyfile is nothing to do rather than a failure, and the check
/// comes before the install hint so neither speaks. `unregister_site` runs on
/// every `dev down`, including in a home where no port was ever forwarded and
/// `ensure_root_caddyfile` therefore never ran; reloading a file that is not
/// there fails with a "no such file" that reads as a broken config.
fn reload_caddy() {
    if !caddyfile_path().exists() {
        return;
    }
    let which = Command::new("which").arg("caddy").output();
    if which.map(|o| !o.status.success()).unwrap_or(true) {
        eprintln!(
            "hint: install Caddy for automatic .{TLD} routing:\n  \
             brew install caddy\n  \
             sudo caddy start --config {}",
            caddyfile_path().display()
        );
        return;
    }

    let caddyfile = caddyfile_path();
    let result = Command::new("caddy")
        .args(["reload", "--config", &caddyfile.to_string_lossy()])
        .output();

    match result {
        Ok(output) if output.status.success() => {}
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if is_caddy_not_running(&stderr) {
                eprintln!("Caddy not running, starting...");
                start_caddy(&caddyfile);
            } else {
                eprintln!("Warning: caddy reload failed: {stderr}");
            }
        }
        Err(e) => {
            eprintln!("Warning: could not run caddy: {e}");
        }
    }
}

/// Whether a failed `caddy reload` means "no Caddy is listening" rather than a
/// real config error. Reload talks to the admin API over a socket, so a dead
/// Caddy surfaces as a dial/connection failure.
fn is_caddy_not_running(stderr: &str) -> bool {
    stderr.contains("dial") || stderr.contains("connection refused")
}

/// Stdout/stderr handles pointing at the Caddy log, truncated per daemon.
///
/// Falls back to a null sink if the file can't be opened — the log is a
/// diagnostic convenience, never a reason to skip starting Caddy.
fn log_stdio() -> (Stdio, Stdio) {
    let _ = std::fs::create_dir_all(caddy_dir());
    match std::fs::File::create(caddy_log_path()) {
        Ok(file) => match file.try_clone() {
            Ok(clone) => (Stdio::from(file), Stdio::from(clone)),
            Err(_) => (Stdio::from(file), Stdio::null()),
        },
        Err(_) => (Stdio::null(), Stdio::null()),
    }
}

/// Launch a detached Caddy daemon via `caddy start`. Best-effort — warns on failure.
///
/// Deliberately does not use `.output()`: `caddy start` spawns a long-lived
/// `caddy run` daemon that inherits these stdout/stderr handles, so piped
/// handles never reach EOF and the wait deadlocks against our own successfully
/// started server. Pointing the daemon at a log file leaves nothing to wait on
/// but `caddy start` itself.
fn start_caddy(caddyfile: &Path) {
    let (stdout, stderr) = log_stdio();
    let child = Command::new("caddy")
        .args(["start", "--config", &caddyfile.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn();

    let mut child = match child {
        Ok(child) => child,
        Err(e) => {
            eprintln!("Warning: could not start caddy: {e}");
            return;
        }
    };

    let log = caddy_log_path();
    match wait_bounded(&mut child, START_TIMEOUT, Duration::from_millis(100)) {
        Some(status) if status.success() => eprintln!("Caddy started."),
        Some(status) => eprintln!(
            "Warning: caddy start failed ({status}); see {}",
            log.display()
        ),
        None => {
            let _ = child.kill();
            let _ = child.wait();
            eprintln!(
                "Warning: caddy start did not finish within {}s; the daemon is detached \
                 and may still be coming up — see {}",
                START_TIMEOUT.as_secs(),
                log.display()
            );
        }
    }
}

/// Check if dnsmasq resolver is configured for the TLD.
fn check_dns_setup() -> bool {
    Path::new(&format!("/etc/resolver/{TLD}")).exists()
}

/// Print one-time dnsmasq setup instructions.
fn print_dns_setup_hint() {
    eprintln!(
        "\nhint: to enable .{TLD} routing, run once:\n  \
         brew install dnsmasq\n  \
         echo 'address=/.{TLD}/127.0.0.1' >> /opt/homebrew/etc/dnsmasq.conf\n  \
         sudo brew services start dnsmasq\n  \
         echo 'nameserver 127.0.0.1' | sudo tee /etc/resolver/{TLD}\n"
    );
}

/// Register forwarded ports with Caddy. Best-effort — warns on failure.
pub fn register_site(workspace: &Path, ports: &[PortEntry]) -> anyhow::Result<Vec<SiteEntry>> {
    let app_name = app_name_from_workspace(workspace);
    ensure_root_caddyfile()?;
    let entries = write_site_config(&app_name, ports)?;
    reload_caddy();

    if !check_dns_setup() {
        print_dns_setup_hint();
    }

    for entry in &entries {
        eprintln!(
            "  → https://{} → localhost:{}",
            entry.hostname, entry.host_port
        );
    }

    Ok(entries)
}

/// Remove a project's Caddy config and reload.
pub fn unregister_site(workspace: &Path) -> anyhow::Result<()> {
    let app_name = app_name_from_workspace(workspace);
    remove_site_config(&app_name)?;
    reload_caddy();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_and_subdomain_names_both_qualify() {
        assert_eq!(qualify_hostname("chuckos"), "chuckos.test");
        assert_eq!(qualify_hostname("api.chuckos"), "api.chuckos.test");
    }

    #[test]
    fn an_already_qualified_name_is_left_alone() {
        assert_eq!(
            qualify_hostname("suggest.chuckos.test"),
            "suggest.chuckos.test"
        );
        assert_eq!(qualify_hostname(" Api.ChuckOS.test "), "api.chuckos.test");
    }

    /// `dev status` reads routes back from the fragment, so the reader has to
    /// keep up with every shape the writer produces.
    #[test]
    fn a_fragment_reads_back_as_the_routes_it_was_written_from() {
        let ports = [
            PortEntry {
                port: 3000,
                custom_name: None,
                keepalive: None,
            },
            PortEntry {
                port: 5163,
                custom_name: Some("api.myapp.test".to_string()),
                keepalive: Some("4s".to_string()),
            },
            PortEntry {
                port: 8080,
                custom_name: None,
                keepalive: None,
            },
        ];
        let (config, entries) = site_config("myapp", &ports);

        assert_eq!(parse_site_config(&config), entries);
        assert_eq!(
            entries
                .iter()
                .map(|e| e.hostname.as_str())
                .collect::<Vec<_>>(),
            ["myapp.test", "api.myapp.test", "myapp-8080.test"]
        );
    }

    #[test]
    fn a_workspace_without_a_fragment_has_no_routes() {
        let home = tempfile::tempdir().unwrap();
        let routes =
            registered_routes_in(&DevHome::at(home.path()), &home.path().join("myapp")).unwrap();
        assert!(routes.is_empty());
    }

    #[test]
    fn routes_are_read_from_the_workspace_folders_fragment() {
        let home = tempfile::tempdir().unwrap();
        let dev_home = DevHome::at(home.path());
        std::fs::create_dir_all(dev_home.caddy_sites_dir()).unwrap();
        let (config, entries) = site_config(
            "my-app",
            &[PortEntry {
                port: 3000,
                custom_name: None,
                keepalive: None,
            }],
        );
        std::fs::write(dev_home.caddy_sites_dir().join("my-app.caddy"), config).unwrap();

        let routes = registered_routes_in(&dev_home, &home.path().join("My_App")).unwrap();

        assert_eq!(routes, entries);
    }

    #[test]
    fn a_missing_root_caddyfile_is_written_with_the_admin_log_quiet() {
        let dir = tempfile::tempdir().unwrap();
        ensure_root_caddyfile_in(dir.path()).unwrap();

        let written = std::fs::read_to_string(dir.path().join("Caddyfile")).unwrap();
        assert_eq!(written, root_caddyfile(dir.path()));
        assert!(written.contains("exclude admin.api"));
        assert!(dir.path().join("sites").is_dir());
    }

    #[test]
    fn a_root_caddyfile_an_older_dev_wrote_is_upgraded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Caddyfile"),
            legacy_root_caddyfile(dir.path()),
        )
        .unwrap();

        ensure_root_caddyfile_in(dir.path()).unwrap();

        let written = std::fs::read_to_string(dir.path().join("Caddyfile")).unwrap();
        assert_eq!(written, root_caddyfile(dir.path()));
    }

    #[test]
    fn a_hand_edited_root_caddyfile_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let edited = "{\n\tdebug\n}\nimport sites/*.caddy\n";
        std::fs::write(dir.path().join("Caddyfile"), edited).unwrap();

        ensure_root_caddyfile_in(dir.path()).unwrap();

        assert_eq!(
            std::fs::read_to_string(dir.path().join("Caddyfile")).unwrap(),
            edited
        );
    }

    #[test]
    fn dial_failure_means_caddy_is_down() {
        assert!(is_caddy_not_running(
            "dial tcp 127.0.0.1:2019: connect: connection refused"
        ));
        assert!(is_caddy_not_running(
            "Error: performing request: Post \"http://localhost:2019/load\": dial unix /tmp/x: connect: no such file or directory"
        ));
    }

    #[test]
    fn config_errors_do_not_mean_caddy_is_down() {
        assert!(!is_caddy_not_running(
            "Error: adapting config using caddyfile: /Users/x/.dev/caddy/Caddyfile:3: unrecognized directive: reverse_prox"
        ));
        assert!(!is_caddy_not_running(""));
    }
}
