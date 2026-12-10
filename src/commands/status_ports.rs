//! The ports section of `dev status`: the host ports this workspace has open,
//! what holds each one (the runtime or a `dev forward` daemon), and the `.test`
//! URLs Caddy serves for them.

use std::path::Path;

use serde_json::{Value, json};

use crate::caddy::{SiteEntry, registered_routes_in};
use crate::commands::forward::{LiveForwarder, live_forwarders_in};
use crate::runtime::{ContainerInfo, ContainerState};
use crate::util::paths::DevHome;

/// What holds a host port open.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PortSource {
    /// The runtime publishes it from a running container.
    Published {
        container: String,
        container_port: u16,
    },
    /// A `dev forward -d` daemon listens on it. Its container port lives only
    /// in the daemon's argv, so it is not reported.
    Forward { pid: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenPort {
    host_port: u16,
    source: PortSource,
}

pub(crate) struct PortsReport {
    open: Vec<OpenPort>,
    routes: Vec<SiteEntry>,
}

/// Read this workspace's forwarders and Caddy routes. A read that fails leaves
/// its half of the report empty and comes back as a warning.
pub(crate) fn build_report(
    home: &DevHome,
    workspace: &Path,
    containers: &[ContainerInfo],
) -> (PortsReport, Vec<String>) {
    let mut warnings = Vec::new();
    let forwarders = live_forwarders_in(home, workspace).unwrap_or_else(|e| {
        warnings.push(format!(
            "Warning: could not read dev forward pid files: {e}"
        ));
        Vec::new()
    });
    let routes = registered_routes_in(home, workspace).unwrap_or_else(|e| {
        warnings.push(format!("Warning: could not read the Caddy routes: {e}"));
        Vec::new()
    });
    (PortsReport::new(containers, forwarders, routes), warnings)
}

impl PortsReport {
    /// Only a running container's ports are open; Apple reports a stopped
    /// container's configured ports as well.
    fn new(
        containers: &[ContainerInfo],
        forwarders: Vec<LiveForwarder>,
        routes: Vec<SiteEntry>,
    ) -> Self {
        let published = containers
            .iter()
            .filter(|c| c.state == ContainerState::Running)
            .flat_map(|c| {
                c.ports.iter().map(|p| OpenPort {
                    host_port: p.host,
                    source: PortSource::Published {
                        container: c.name.clone(),
                        container_port: p.container,
                    },
                })
            });
        let forwarded = forwarders.into_iter().map(|f| OpenPort {
            host_port: f.host_port,
            source: PortSource::Forward { pid: f.pid },
        });
        let mut open: Vec<OpenPort> = published.chain(forwarded).collect();
        open.sort_by_key(|p| p.host_port);
        Self { open, routes }
    }

    fn url_for(&self, host_port: u16) -> Option<String> {
        self.routes
            .iter()
            .find(|r| r.host_port == host_port)
            .map(route_url)
    }

    pub(crate) fn ports_json(&self) -> Value {
        Value::Array(
            self.open
                .iter()
                .map(|port| {
                    let mut value = match &port.source {
                        PortSource::Published {
                            container,
                            container_port,
                        } => json!({
                            "hostPort": port.host_port,
                            "source": "published",
                            "container": container,
                            "containerPort": container_port,
                        }),
                        PortSource::Forward { pid } => json!({
                            "hostPort": port.host_port,
                            "source": "forward",
                            "pid": pid,
                        }),
                    };
                    // Absent rather than null: T3 reads a port with no `url` as a bare port.
                    if let Some(url) = self.url_for(port.host_port) {
                        value["url"] = json!(url);
                    }
                    value
                })
                .collect(),
        )
    }

    pub(crate) fn urls_json(&self) -> Value {
        Value::Array(
            self.routes
                .iter()
                .map(|route| {
                    json!({
                        "url": route_url(route),
                        "hostname": route.hostname,
                        "hostPort": route.host_port,
                    })
                })
                .collect(),
        )
    }

    /// One row per open port, then one per route whose port nothing here holds
    /// open. Empty when there is neither.
    pub(crate) fn render(&self) -> String {
        let open = self.open.iter().map(|port| {
            let target = match &port.source {
                // The container table above already names it, and a vsc-* name
                // is 75 characters wide.
                PortSource::Published { container_port, .. } => {
                    format!("container:{container_port}")
                }
                PortSource::Forward { pid } => format!("dev forward (PID {pid})"),
            };
            (port.host_port, target, self.url_for(port.host_port))
        });
        let unheld = self
            .routes
            .iter()
            .filter(|route| !self.open.iter().any(|p| p.host_port == route.host_port))
            .map(|route| (route.host_port, "-".to_string(), Some(route_url(route))));
        let rows: Vec<String> = open
            .chain(unheld)
            .map(|(port, target, url)| {
                format!("{port:<8} {target:<30} {}", url.as_deref().unwrap_or("-"))
            })
            .collect();
        if rows.is_empty() {
            return String::new();
        }
        format!(
            "\n{:<8} {:<30} URL\n{}\n",
            "PORT",
            "TARGET",
            rows.join("\n")
        )
    }
}

fn route_url(route: &SiteEntry) -> String {
    format!("https://{}", route.hostname)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::PortMapping;
    use std::collections::HashMap;

    fn container(name: &str, state: ContainerState, ports: &[(u16, u16)]) -> ContainerInfo {
        ContainerInfo {
            id: format!("{name}-id"),
            name: name.to_string(),
            state,
            labels: HashMap::new(),
            image: "ubuntu:24.04".to_string(),
            ports: ports
                .iter()
                .map(|&(host, container)| PortMapping { host, container })
                .collect(),
        }
    }

    fn route(hostname: &str, host_port: u16) -> SiteEntry {
        SiteEntry {
            hostname: hostname.to_string(),
            host_port,
        }
    }

    #[test]
    fn published_and_forwarded_ports_list_by_host_port_with_their_urls() {
        let report = PortsReport::new(
            &[container("app", ContainerState::Running, &[(5000, 80)])],
            vec![LiveForwarder {
                host_port: 4000,
                pid: 1234,
            }],
            vec![route("myapp.test", 5000)],
        );

        assert_eq!(
            report.ports_json(),
            json!([
                {"hostPort": 4000, "source": "forward", "pid": 1234},
                {"hostPort": 5000, "source": "published", "container": "app",
                 "containerPort": 80, "url": "https://myapp.test"},
            ])
        );
        assert_eq!(
            report.urls_json(),
            json!([{"url": "https://myapp.test", "hostname": "myapp.test", "hostPort": 5000}])
        );
    }

    #[test]
    fn a_stopped_containers_ports_are_not_open() {
        let report = PortsReport::new(
            &[container("app", ContainerState::Stopped, &[(3000, 3000)])],
            Vec::new(),
            Vec::new(),
        );

        assert_eq!(report.ports_json(), json!([]));
        assert_eq!(report.render(), "");
    }

    /// A forwarder killed with -9 leaves its route behind. The table still
    /// shows the URL, with nothing behind it.
    #[test]
    fn a_route_whose_port_nothing_holds_renders_with_no_target() {
        let report = PortsReport::new(
            &[container("app", ContainerState::Running, &[(3000, 3000)])],
            Vec::new(),
            vec![route("myapp.test", 3000), route("myapp-4000.test", 4000)],
        );

        assert_eq!(
            report.render(),
            format!(
                "\n{:<8} {:<30} URL\n{:<8} {:<30} https://myapp.test\n{:<8} {:<30} https://myapp-4000.test\n",
                "PORT", "TARGET", 3000, "container:3000", 4000, "-"
            )
        );
    }

    #[test]
    fn a_workspace_with_nothing_on_disk_reports_nothing_and_no_warning() {
        let home = tempfile::tempdir().unwrap();
        let workspace = home.path().join("myapp");

        let (report, warnings) = build_report(&DevHome::at(home.path()), &workspace, &[]);

        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(report.ports_json(), json!([]));
        assert_eq!(report.urls_json(), json!([]));
    }

    #[test]
    fn an_unreadable_forward_dir_is_a_warning_not_an_empty_list() {
        let home = tempfile::tempdir().unwrap();
        let dev_home = DevHome::at(home.path());
        std::fs::write(dev_home.forward_dir(), "not a directory").unwrap();

        let (_, warnings) = build_report(&dev_home, &home.path().join("myapp"), &[]);

        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("dev forward"), "{warnings:?}");
    }
}
