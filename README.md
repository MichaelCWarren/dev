# dev

`dev` is a terminal-first devcontainer CLI. It brings up a [devcontainer](https://containers.dev/) from a `devcontainer.json` and lets you drop into its shell from the terminal — no VS Code process required.

It exists because running an AI coding agent inside a devcontainer used to mean keeping VS Code open just to host the container. An agent does not need an IDE; it needs a shell. `dev` started as a way to get that shell: bring the container up, enter it, and let the agent run inside. Everything else the CLI does grew from that.

## How it got here

The project evolved in a few steps:

1. **Terminal-first container access** — `dev up` brings a container up from `devcontainer.json`; `dev shell` and `dev exec` run inside it without VS Code.
2. **Composable configuration** — a base config under `~/.dev/base`, reusable global templates, and per-runtime configs merge as layers, so preferences set once apply everywhere.
3. **Pluggable runtimes** — Docker and Podman are auto-detected today; Apple Containers is an opt-in, macOS-only path that is still evolving.
4. **VS Code attach** — `dev open` launches VS Code attached to the *same* running container, so the terminal-first flow and the IDE flow share one container instead of starting parallel ones.

## Install

```sh
cargo install devcontainer
```

The binary is named `dev`. From source:

```sh
cargo install --path .
```

## The terminal-first flow

The core loop is two commands. From a project with a `.devcontainer/devcontainer.json`:

```sh
# Bring the container up (builds the image if needed, starts the container)
dev up

# Drop into an interactive shell inside the running container
dev shell
```

`dev shell` opens an interactive shell as the configured `remoteUser`, in the workspace folder, with `REMOTE_CONTAINERS=true` set — the same environment VS Code's devcontainer integration would give you. It probes for `zsh`, `bash`, then `sh`; pass `--shell /bin/bash` to force one.

**Pasting files into the container.** Terminals such as cmux turn a clipboard image into a
temp file and paste its path, which names nothing inside a container. `dev shell` watches for
a bracketed paste naming a regular file on the host up to 32 MiB, copies it to
`/tmp/dev-paste/<name>` in the container as the session user (the name reduced to a
shell-safe subset), and pastes that path instead, so Claude Code attaches it — on every
runtime, Docker, Podman, and Apple Containers alike. A pasted path is only swapped when it
resolves, symlinks followed, under the home directory or a temp directory (`$TMPDIR`, `/tmp`),
so a system path like `/etc/hosts` is pasted as typed. Anything else in a paste is forwarded
byte for byte, and a path that does not exist on the machine running `dev` is left alone: over
ssh, cmux uploads the file to the server first and pastes the server path, which `dev shell`
running there then carries into the container. Shift+Enter is rewritten the same way, into a
plain carriage return, since containers don't always understand the escape sequence terminals
send for it. (`dev exec -it` does neither rewrite.) cmux also gets a sidebar integration of its own, described in
[cmux status pills](#cmux-status-pills) below.

To run a one-off command instead of an interactive shell:

```sh
dev exec -- cargo test
dev exec -u root -- apt-get update
echo '{}' | dev exec -i -- jq .
dev exec -it -- bash
```

Without `-i` the command reads EOF at once; with it, `dev`'s stdin is forwarded. Output streams as it is produced, with stdout and stderr kept separate (never merged) and the bytes untouched. Everything after the first command word belongs to the command, so `dev exec python -i` runs `python -i`. The exit status is the command's own. It is 125 when `dev` itself fails (no running container, a runtime error, a secret that cannot resolve) and 128+N when `dev` is killed by signal N. An image with no `/bin/sh` still runs the command, without a session record.

`-t` allocates a TTY and needs `-i`, so use `dev exec -it -- <cmd>`. It exits 125 when stdin is not a terminal. Keystrokes are forwarded untouched: no Shift+Enter rewrite and no paste bridge, unlike `dev shell`.

This is the shape an AI coding agent uses: `dev up` once, then `dev shell` (or `dev exec -- <agent command>`) to do its work inside the container. Agents that speak over stdin/stdout use `dev exec -i`. No editor is running.

If you have no `.devcontainer/` yet, scaffold one:

```sh
dev init                                  # minimal .devcontainer/ with a Dockerfile
dev new                                   # interactive: pick a template, writes a recipe
dev new --template rust                   # by template id
```

`dev init` writes a real `devcontainer.json` plus a Dockerfile. `dev new` instead writes a
`recipe.json` that references a global template by name (see [Recipes](#recipes-workspace-vs-user-scope));
the full config is composed at build/run time. `--template` takes the short id from the `ID`
column of `dev list templates`, not a fully qualified OCI reference.

### Git worktrees

`dev exec` and `dev shell` run from the worktree's top folder use the worktree's own container
when one is running, and otherwise the main checkout's, starting in the worktree's folder. The
config and secrets are then the main checkout's too. That container has to see the worktree:
one inside the main checkout, such as `.worktrees/fix`, comes with the checkout's mount, and
one elsewhere needs a mount at its host path. `dev up` in a worktree still gives it a container
of its own.

Git works in there only if the worktree's link to the main checkout resolves inside the
container. Mount the checkout at its host path (`"workspaceFolder": "${localWorkspaceFolder}"`),
or, for a worktree inside the checkout, create it with `git worktree add --relative-paths`,
which needs git 2.48 or later on the host and in the container.

## Bringing a container up with `dev up`

`dev up` resolves the effective config (merging the layers below), builds the derived image if features have changed, creates and starts the container, runs lifecycle hooks, and prints `Container '<name>' is ready.`

For workspace-scoped commands, `dev` uses the effective devcontainer `workspaceFolder` as the working directory. This includes lifecycle hooks, `dev exec`, and `dev shell`, even when `dev up` reuses an existing Docker or Podman container whose own `WorkingDir` was configured differently. If that folder is not usable in the container, the command fails instead of continuing from an unrelated fallback directory. Dotfiles setup, port-forward helper commands, and the existing Compose path keep their own command-specific directory behavior.

```sh
dev up                  # build if needed and start
dev up --rebuild        # rebuild the image even if it exists
dev up --no-cache       # rebuild without cache
dev up --no-base        # skip ~/.dev/base for this run
dev up --ports 3000     # override forwardPorts (host:container or just port)
dev up --buildkit       # BuildKit-optimized feature installation
```

`--frozen-lockfile` errors if `devcontainer-lock.json` is missing or its features don't match, for reproducible builds.

`--update-remote-user-uid-default` (`on` by default, also accepted by `dev build`) sets the fallback for `updateRemoteUserUID` when the config doesn't declare it: on Linux, `on` rebuilds the image with the `remoteUser`'s UID/GID remapped to yours so bind-mounted files stay writable. `never` disables the remap even when the config asks for it. It is a no-op on macOS, and when `remoteUser` is `root` or a numeric UID.

Once the container is ready, the terminal-first entry points all attach to that same running container:

```sh
dev shell               # interactive shell
dev exec -- cargo build # one command
dev status              # container state (add --json for machine-readable)
dev down                # stop (add --remove to delete the container)
```

`dev status` also reports the runtime section: the socket and daemon behind it, what a container on it can reach on the host, and, against the running container, a `secrets` row (which keys the last `dev up` took from the `op` fallback) plus five live checks (host alias, SSH agent, docker-in-docker, cmux relay, ssh server), with `secrets` listed first. `--json` returns `{"containers": [...], "runtime": {...}}` — a breaking change from the bare array `dev status --json` used to return.

## Attaching VS Code to the running container

`dev open` launches VS Code attached to the container that `dev up` already started — it does not start a second one. The terminal-first flow and the IDE flow share a single container.

```sh
dev up          # terminal-first: container is up
dev open        # VS Code attaches to that running container
dev open --insiders   # use VS Code Insiders instead
```

`dev open` builds a `vscode-remote://dev-container+…` URI from the workspace path. When the config lives outside the workspace (user-scoped or recipe-based), it embeds the composed `devcontainer.json` path so VS Code's devcontainer CLI gets `--config` pointed at the right file.

> **Recipes and "Reopen in Container":** a recipe-based project has no `devcontainer.json` on disk for VS Code to read, so the editor's "Reopen in Container" has nothing to open. Run `dev up` and `dev open` instead. `dev vscode repair` re-links *legacy* user-scoped projects that still keep a real `devcontainer.json`; it refuses recipe projects rather than leaving a link that resolves to nothing.

## Viewing logs (`dev logs`)

`dev up` persists every lifecycle hook's output — success and failure alike — to `~/.dev/logs/<workspace-hash>/hooks.log` (created `0600`, since hook output can carry secret material). The previous run is kept once, as `hooks.prev.log`. Hooks print nothing to the terminal on success, so this log is how a failed `dev up` gets replayed after the fact:

```sh
dev logs            # hook log, then each workspace container's logs
dev logs --hooks    # hook log only — works with no runtime running
dev logs --follow   # stream container logs
dev logs --tail 100 # last 100 lines of container logs
```

On the non-compose path the container's own log stream is usually short — PID 1 is the keep-alive (or a feature entrypoint chain), and hooks run as execs, which the runtime does not capture in `docker logs`. The hook log is the record of what `dev up` actually ran. Compose projects log through `docker compose logs` / `podman compose logs`, which covers every service in the project, not just the primary one.

## Layered configuration

`dev` merges config layers so you set preferences once and they apply everywhere. Layers merge in this order, lowest to highest priority:

```
1. Global template     ~/.dev/global/<name>/.devcontainer/devcontainer.json
2. Base config         ~/.dev/base/devcontainer.json
3. Runtime config      ~/.dev/<runtime>/devcontainer.json
4. Project config      .devcontainer/devcontainer.json  (or a recipe — see below)
```

A project with its own `.devcontainer/devcontainer.json` merges just the base config beneath it (no global template or runtime layer). A **recipe** project composes all four layers at build/run time.

### Base config

`~/.dev/base/devcontainer.json` holds user-wide defaults applied to every container — preferred features, `remoteUser`, environment, etc.

```sh
dev base edit                                       # open in $EDITOR
dev base new                                        # interactive, with feature selection
dev base config set remoteUser vscode
dev base config set defaultRuntime apple            # docker, podman, or apple
dev base config set dockerSocket /var/run/docker.sock
dev base config add features ghcr.io/devcontainers/features/common-utils:2
dev base config add remoteEnv EDITOR=vim
dev base config unset defaultRuntime                # return runtime selection to auto-detect
```

If no base config exists, the layer is skipped. Pass `--no-base` to `dev up`/`dev build` to skip the devcontainer settings in this layer for one run. The base layer is merged in memory only — it is never written into the project's own config, and features it contributes are kept out of the project's `devcontainer-lock.json`.

`defaultRuntime` is a `dev` preference stored in this same base config file, not a separate runtime config. It accepts `docker`, `podman`, or `apple` and applies to every command that selects a container runtime (`up`, `build`, `shell`, `exec`, `status`, `down`, `forward`, `open`, and recipe-project `config`). Removing it leaves no stale state and restores the same automatic runtime selection used by a fresh install. `--no-base` skips base devcontainer settings for `up` and `build`; it does not disable `defaultRuntime`, because runtime selection happens before the effective devcontainer config is loaded.

`sshAgent.allowRelay` is a third base-scope-only preference: it permits a project to ask for the SSH agent relay, and nothing else grants that. See [SSH agent relay](#ssh-agent-relay-sshagentallowrelay--sshagentrelay). Like `defaultRuntime`, it is a `dev` preference rather than devcontainer content, so `--no-base` does not withdraw it.

`secrets.fallback` and `secrets.opTimeoutSeconds` are base-scope-only preferences for the `op` secret fallback: `secrets.fallback` (default off; `dev base config set secrets.fallback true` turns it on) lets `dev` save `op` values and use the last saved one when `op` fails, and `secrets.opTimeoutSeconds` (default 30) bounds how long `op` may run. The saved values are encrypted, but the password file sits beside them, so the protection is about that of a 0600 file. See [secrets](docs/secrets.md#when-a-provider-is-down-the-fallback).

`dockerSocket` is the same kind of base-scope-only preference: it pins the exact docker-API socket `dev` connects to (Docker Desktop, OrbStack, Colima and plain Engine all connect as `docker`; see [Container runtimes](#container-runtimes)), skipping the candidate walk entirely. It must be an absolute path — no `~` expansion — and a pin that does not exist is reported as a failure rather than falling back to the defaults, so a stale pin never silently resolves to the wrong daemon. `dev config set dockerSocket` in a project (rather than `dev base config set`) is refused the same way a non-base `defaultRuntime` is.

### Global templates

`~/.dev/global/<name>/` are reusable starter kits you save once and apply to any project — a "rust" template with your toolchain, a "node" template with your Node setup.

```sh
dev global new --name my-rust          # interactive: pick a registry template, options, features
dev global list
dev global edit my-rust                # open its config in $EDITOR
dev global config my-rust add features ghcr.io/devcontainers/features/node:1
dev global remove my-rust
```

### Recipes: workspace vs user scope

`dev new` lets you choose where the config lives:

- **Workspace scope** — writes `.devcontainer/recipe.json` (plus template aux files) into the project, committed and shared with the team.
- **User scope** — writes a lightweight recipe to `~/.dev/devcontainers/<folder>/`, keeping the workspace clean and personal to you.

A recipe references its global template **by name** and stores per-project overrides; the full config is composed at build/run time. Because the template is named rather than copied, **each machine needs a global template of that name** in `~/.dev/global/`. On a fresh clone, run `dev new` and pick the same template; `dev up` names the missing template and where it looked if it isn't there yet.

Recipe-based projects keep `recipe.json` as the durable source of truth. `dev up` and `dev build` compose the recipe in memory with the current base and runtime layers, so edits to `~/.dev/base/devcontainer.json` take effect on the next run without regenerating project state.

### How layers merge

Higher-priority layers override lower ones, with behavior depending on the field type:

| Field type | Merge strategy | Examples |
|-----------|----------------|----------|
| Scalar | Higher priority wins | `image`, `remoteUser`, `name` |
| Array | Concatenate (deduplicated) | `mounts`, `forwardPorts` |
| Array | Concatenate (order preserved, not deduplicated) | `runArgs` |
| Map | Merge (higher priority keys win) | `remoteEnv`, `containerEnv`, `caddy`, `cmux`, `sshAgent`, `sshServer`, `usher` |
| Features | Union (all features combined) | `features` |
| Lifecycle commands | Named-command objects union (higher priority wins per name); string and array forms follow scalar rules | `postCreateCommand`, `onCreateCommand` |

`runArgs` is not deduplicated because repeated flags such as `--env-file` are
legitimate and their left-to-right order is semantically meaningful (see
[runArgs support](#runargs-support) below).

**Selector precedence.** Whichever of `image`, `build`, or `dockerComposeFile` a project's own `.devcontainer/devcontainer.json` declares is authoritative: competing selectors from lower layers are dropped, not merged — so a base config `image` cannot turn a `build`- or compose-based project into an image-based one. A recipe project has no `devcontainer.json`, so the same rule applies to the highest layer that declares a selector (recipe overrides, then runtime, then base). `dev config set image` on a recipe therefore drops a `build` inherited from the global template.

Command-line overrides such as `dev up --ports` are applied last, on top of the merged result.

### Where did this value come from? (`dev config explain`)

`dev config explain` prints the effective merged config annotated with the layer each value came from, the way `git config --show-origin` does for git:

```
# effective config for /Users/me/proj (recipe project, runtime layer: docker)
# layers (lowest to highest priority):
#   global-template:rust-dev   ~/.dev/global/rust-dev/.devcontainer/devcontainer.json
#   base                       ~/.dev/base/devcontainer.json
#   runtime:docker             ~/.dev/docker/devcontainer.json   (absent)
#   recipe-features            .devcontainer/recipe.json
#   recipe-customizations      .devcontainer/recipe.json
containerEnv.EDITOR = "vim"  <- base
features["ghcr.io/devcontainers/features/node:1"] = {}  <- recipe-features
image = "mcr.microsoft.com/devcontainers/rust:1"  <- global-template:rust-dev
postCreateCommand.setup = "cargo fetch"  <- recipe-customizations
# dropped by selector precedence: build (the highest layer's image/build/compose choice wins)
```

It runs the same tracked merge `dev up` performs, so it always agrees with what a container would actually get — unlike `dev config list`, which shows the project file alone on a direct-config project. `--json` emits the report as a machine-readable object; `--no-base` previews the merge without the base layer; the global `--runtime` flag picks which runtime layer is applied. Duplicate array entries are credited to the first layer that contributed them, and `${...}` variables are shown unexpanded, since substitution happens per consumer at run time.

### Derived images and disk use

When a config declares features, `dev up` and `dev build` layer them onto a derived image tagged `vsc-<folder>-<workspace-hash>-features-<digest>` — the base image name `dev` derives for the workspace, plus a `-features-` suffix. The digest covers the effective config values that shape the image: the base image *selector* (`image`, or `build.dockerfile`/`context`/`args`), the declared `features`, `remoteUser`, `containerEnv`, and `remoteEnv`. Edit any of those and the next run builds a new image rather than reusing a stale one — which is what keeps a cached image from silently omitting base-config changes.

The digest covers selectors, not the files they point at. Editing a `Dockerfile` referenced by `build.dockerfile` leaves the digest unchanged, so the cached image is reused; pass `--rebuild` or `--no-cache` after changing Dockerfile contents.

Feature-declared mounts are applied when the container is created, ahead of the project's own `mounts` (so a project mount can override a feature's target; duplicate targets are not deduplicated — the later mount wins, as in Docker). Mount sources may use `${devcontainerId}`, which resolves to a stable per-workspace id (the SHA-256 of the workspace path — the same hash in the container name), so a feature volume like docker-in-docker's `dind-var-lib-docker-${devcontainerId}` keeps its data across container recreations. The id differs from the reference devcontainer CLI's, so such volumes are not shared with containers created by VS Code. On Apple Containers, named-volume feature mounts are skipped with a warning, since virtiofs can only share host paths.

Feature-declared entrypoints are applied too, chained in install order ahead of the keep-alive command (`Entrypoint = [e1, e2]`, `Cmd = ["sleep", "infinity"]`). Spec-conformant feature entrypoints are `exec "$@"` wrappers, so each execs the next and the final one execs the keep-alive — which is how docker-in-docker's `docker-init.sh` starts the nested daemon. Each entrypoint is one argv token. On Docker Compose the chain is injected as the service's `entrypoint`; Compose ignores the image's own CMD when entrypoint is overridden, so a service that relies on its image CMD should declare an explicit `command` (devcontainer compose files conventionally use `command: sleep infinity`). On Apple Containers the chain maps onto the init process the same way.

A cached features image carries a `devcontainer.metadata` label, and `dev up` restores the feature contributions recorded there — mounts, entrypoints, capabilities, and lifecycle hooks — when it creates a container from that image without rebuilding. Lifecycle hooks are container-scoped: `dev down --remove` followed by `dev up` creates a *new* container, so `onCreateCommand`, `postCreateCommand`, and `postStartCommand` run again even though the image came from cache.

Superseded images are left behind rather than overwritten in place, so editing features or base config accumulates old `-features-` tags over time. `dev prune` removes exactly the stale ones for the current workspace:

```sh
dev prune --dry-run   # list what would be removed and what is kept
dev prune             # remove superseded feature images
```

The keep set is resolved the same way `dev up` resolves the current image — both with and without the base layer, so a `dev up --no-base` image survives — plus every image an existing container still references, including secondary compose services. Only tags with the derived digest shape and the `:latest` reference `dev` builds are candidates, so compose service images and user-applied tags like `:backup` are never touched. Dangling images left behind by rebuilds are removed too, identified by the workspace label `dev` bakes into the images it builds; images built by older `dev` versions carry no label, so `docker image prune` still covers those. Removal is never forced: an image the daemon reports in use is skipped and reported. Prune fails closed when no devcontainer config can be resolved, and is not yet supported on Apple Containers. The manual runtime commands (`docker image ls --filter 'reference=vsc-*-features-*'`, `docker image prune`) still work if you prefer them.

## Container runtimes

`dev` auto-detects a running runtime on startup. **Docker** and **Podman** are the supported, auto-detected runtimes today; Docker Desktop, OrbStack, Colima and plain Engine all connect as `docker`. If both are running, Podman is preferred; if neither is, `dev` prints a targeted hint (start your Docker daemon, or `podman machine start`).

```sh
dev up                       # auto-detect
dev up --runtime podman      # force a runtime
dev up --runtime docker
```

Runtime selection precedence is:

1. `--runtime <docker|podman|apple>` on the command line.
2. `defaultRuntime` in `~/.dev/base/devcontainer.json`.
3. Automatic Docker/Podman detection.

The global `--runtime` flag can be placed before or after the subcommand, and it always overrides the configured default for that one invocation.

Connecting to `docker` walks an ordered list of candidate sockets and pings each, stopping at the first that answers:

1. `dockerSocket` in `~/.dev/base/devcontainer.json`, when set — exclusive of every other candidate below.
2. The unix socket named by `DOCKER_HOST`, when it starts with `unix://`.
3. `/var/run/docker.sock`.
4. `~/.docker/run/docker.sock` (Docker Desktop).
5. `~/.orbstack/run/docker.sock` (OrbStack).
6. `~/.colima/default/docker.sock` (Colima).
7. `$XDG_RUNTIME_DIR/docker.sock`.

Only paths that exist are tried. A `dockerSocket` pin that does not exist fails outright rather than falling through to the rest of the list.

```sh
dev base config set defaultRuntime apple
dev up                         # uses Apple Containers
dev status                     # uses the same configured default
dev up --runtime docker        # one-command override
dev base config unset defaultRuntime
dev up                         # back to Docker/Podman auto-detection
```

Invalid configured values name the bad value and the accepted values (`docker`, `podman`, `apple`) and tell you to change or unset `defaultRuntime`. If the configured runtime is valid but unavailable on the host, `dev` reports that it came from `defaultRuntime` and tells you how to start that runtime, choose another one, or unset the preference. If the configured runtime is not compiled into the binary, `dev` reports that separately; for Apple Containers, build on macOS with `--features apple`, choose another runtime, or unset the preference.

**Apple Containers** is an opt-in, macOS-only runtime that talks to the native container stack over XPC rather than the Docker API. It is **not** auto-detected: you must build with the `apple` feature and select it with `--runtime apple` or `dev base config set defaultRuntime apple`. It is still evolving — compose-based configs and some flows route through the Docker/Podman compose CLI and are not available under it.

```sh
# build with Apple Containers support (macOS, needs protoc on PATH)
cargo build --release --features apple

dev up --runtime apple
```

Docker Compose (`dockerComposeFile`) is supported for the full lifecycle — build, up, down, shell, exec, features, UID remapping — and uses `docker compose` or `podman compose` depending on the selected runtime.

After Compose starts services and `dev` resolves the configured `service`
container, `dev up` waits up to 15 seconds for that target container to become
usable for Dev-controlled execs before it runs lifecycle hooks or reports
success. It returns as soon as the target container is running, discoverable by
the workspace labels `dev exec` uses, and able to start and report a trivial
command. A target service the runtime reports as stopped or exited fails
straight away, with the Compose service and container context needed to go read
its logs, since lifecycle hooks would fail the same way. A runtime that cannot
be asked about the service, and a service that keeps running but never accepts
usable execs, are both retried within that same 15-second budget and reported
only once it is spent. This is not an application-health gate: Compose
healthchecks and `depends_on` remain the project's mechanism for waiting on
databases, web servers, or other service-level readiness.

## runArgs support

`devcontainer.json`'s `runArgs` is a list of Docker/Podman `run` flags. `dev`
does not shell out to `docker run`, so it cannot pass arbitrary CLI flags
through to the daemon. Instead it translates a supported subset of `runArgs`
into existing container-create fields for the image-based Docker/Podman path,
and rejects every other flag *before* host lifecycle commands, image builds,
lockfile writes, existing-container reuse, or container creation with an
actionable error. Docker Compose (`dockerComposeFile`) has no global
container-create argument channel. If a project declares non-empty `runArgs`,
`dev` fails with Compose service-definition guidance; inherited base/runtime
`runArgs` are ignored on Compose so lower-layer Docker/Podman defaults do not
break unrelated Compose projects. (See
[issue #5](https://github.com/squirrelsoft-dev/dev/issues/5):
previously every `runArg` was parsed and then dropped.)

### Supported flags

| Flag | Forms accepted | Translates to |
|------|----------------|---------------|
| `--env-file` | `--env-file PATH`, `--env-file=PATH` | env entries read from the file |
| `--env` | `--env KEY=VALUE`, `--env=KEY=VALUE` | a `KEY=VALUE` env entry |
| `-e` | `-e KEY=VALUE`, `-eKEY=VALUE` | a `KEY=VALUE` env entry |
| `--cap-add` | `--cap-add VALUE`, `--cap-add=VALUE` | HostConfig `CapAdd` entries |
| `--security-opt` | `--security-opt VALUE`, `--security-opt=VALUE` | HostConfig `SecurityOpt` entries |
| `--userns` | `--userns VALUE`, `--userns=VALUE` | HostConfig `UsernsMode`; last value wins |
| `--memory` | `--memory SIZE`, `--memory=SIZE`, `-m SIZE`, `-mSIZE`, `-m=SIZE` | HostConfig `Memory` in bytes; last value wins |
| `--memory-swap` | `--memory-swap SIZE`, `--memory-swap=SIZE` | HostConfig `MemorySwap` in bytes, `-1` for unlimited; last value wins |
| `--cpus` | `--cpus N`, `--cpus=N` | HostConfig `NanoCpus` (N × 10⁹); last value wins |
| `--privileged` | `--privileged` only | HostConfig `Privileged=true` |
| `--init` | `--init` only | HostConfig `Init=true` |

Repeated env files, env flags, capabilities, and security options are
preserved; repeated duplicate capabilities/security options are sent once in
stable order after feature-contributed values. Boolean assignments such as
`--init=true` and `--privileged=false` are rejected; use the bare flag. For
value-taking two-token forms, the next token must be a non-empty value, not
another flag. A negative number after `--memory`, `--memory-swap` or `--cpus`
is read as its value, so `--memory-swap -1` works and `--cpus -1` is reported
as a bad value.

Sizes follow Docker's parser (go-units `RAMInBytes`): a number, then an
optional space and an optional unit `k`, `m`, `g`, `t`, or `p` in binary
multiples, case-insensitive, optionally followed by `b` or `ib`; a bare `b` means
bytes (`16g`, `16GB`, `16GiB`, `512m`, `1.5g`). `dev` also checks what the daemon
would refuse at create: `--memory` under 6m, `--memory-swap` without
`--memory`, and `--memory-swap` below `--memory` (it is memory plus swap). Both
checks fail before side effects.

`--cpus` takes a positive decimal number of CPUs with at most 9 decimal places
(`8`, `1.5`, `.5`). Zero, negatives, exponents (`1e3`) and fractions (`1/2`) are
rejected; Docker's own CLI takes the last two, `dev` does not.

A container keeps the options it was created with. `dev up` records the non-env
runArgs options in the container's `dev.run-args-options` label, and when it
reuses a container whose label differs from the config, it warns and says to run
`dev up --rebuild`. Env values stay out of the label because they can be
secrets. A container created before the label existed warns once the config
asks for any option, until it is rebuilt.

Apple Containers supports only the environment subset (`--env-file`, `--env`,
and `-e`). Runtime options such as `--cap-add`, `--security-opt`, `--userns`,
`--memory`, `--memory-swap`, `--cpus`, `--privileged`, and `--init` fail before side
effects when `--runtime apple` or `defaultRuntime: "apple"` selects Apple.

### The reporter's configuration

This is the exact configuration from issue #5, and it now works on both Docker
and Podman:

```json
"runArgs": ["--env-file", "${localWorkspaceFolder}/.devcontainer/.env"]
```

`${localWorkspaceFolder}` is substituted *before* the file is opened, so the
path resolves against the workspace just as it does in your editor.

On versions before this fix, the direct workaround for issue #5 is to move the
values into `containerEnv` or start the container through an editor/Docker CLI
path that already honors `runArgs`.

### Env-file format

Env files are parsed with Docker-compatible behavior (matching `docker/cli`'s
`pkg/kvfile`):

- the file must be valid UTF-8 (a leading UTF-8 BOM is tolerated);
- leading whitespace is trimmed on each line; **trailing whitespace is part of
  the value** and kept;
- blank lines and lines whose first non-blank character is `#` are ignored;
- `KEY=VALUE` keeps the value verbatim — there is **no quoting, interpolation,
  or escaping** (quotes are part of the value);
- a bare env-file `KEY` (no `=`) passes the host environment variable through:
  if it is set on the host it becomes `KEY=value`, and if it is unset the key
  is **omitted** rather than invented as an empty value;
- a key may not be empty or contain whitespace.

Relative env-file paths resolve against the workspace folder — the `dev`
equivalent of the directory `docker run` is invoked from.

For `--env KEY` / `-e KEY`, Dev uses the host value when `KEY` is set. If it is
unset, Dev fails with a precise error instead of forwarding a bare key, because
the daemon API path cannot safely represent Docker CLI's "explicitly unset this
key" behavior without accidentally leaving an image-provided value in place.

### Precedence

Environment is applied in this order, with the last value for a key winning:

1. the image's own environment (lowest);
2. `dev`'s effective `containerEnv` overlays it;
3. Dev's current create-time `remoteEnv` layer overlays `containerEnv`;
4. all `--env-file` entries from `runArgs`, in their relative order;
5. all explicit `--env`/`-e` entries from `runArgs`, in their relative order.

This matches Docker CLI precedence for env files and explicit env flags:
explicit `--env`/`-e` entries override duplicate env-file values even if the
flag appears before the file in `runArgs`. `remoteEnv` is documented here as
Dev's current create-time behavior; changing that is outside this issue.

### Failure behavior

A missing, unreadable, malformed, or non-UTF-8 env file fails before container
creation with an error naming the file path and the offending line number. The
error never includes env-file contents or secret values — only the variable
**name** (which is not a secret) and the line number.

### Workaround for unsupported flags

If you need a flag `dev` does not yet translate, use the equivalent
first-class devcontainer property where one exists. Common mappings:

| `runArgs` flag | First-class devcontainer property |
|----------------|-----------------------------------|
| `--network` | (no equivalent yet — file an issue) |
| `--add-host` | (no equivalent yet — file an issue) |
| `--cap-add` | supported directly in `runArgs` |
| `--security-opt` | supported directly in `runArgs` |
| `--userns` | supported directly in `runArgs` on Docker/Podman image-based containers |
| `--privileged` | supported directly in `runArgs` |
| `--init` | supported directly in `runArgs` |
| `--publish` | `forwardPorts` |
| `--volume` / `--mount` | `mounts` / `volumes` |

For Docker Compose projects, put equivalents directly on the configured
Compose service, for example `init: true`, `privileged: true`, `cap_add`,
`security_opt`, or service-specific namespace/network settings where your
Compose implementation supports them.

## Secrets

`dev` can fetch secret values itself and inject them into the container. A
`secrets.json` beside your devcontainer config holds *references*, a provider name
and a locator, and never values, so nothing has to be exported in your shell. `dev`
never writes a resolved value to the host's disk. An `up` value sits in a tmpfs
inside the container, which is memory, not disk.

```json
{
  "version": 1,
  "secrets": {
    "LINEAR_API_KEY": "op://Private/Linear CLI/credential"
  }
}
```

Five providers are built in: `env`, `file`, `op` (1Password), `keychain`
(macOS), and `exec` (any command's stdout). Anything else resolves to a
`dev-secret-<name>` executable on `PATH`.

Two `dev up` flags. `--secrets <path>` reads references from somewhere else
instead of the sidecar; it replaces the sidecar and never merges with it.
`--secrets-file <path>` takes a flat JSON map of literal values, for
`devcontainers/cli` compatibility. `dev exec`, `dev shell` and ssh sessions
re-resolve the sidecar's `exec` entries on every invocation, so a rotated one
reaches the next command with no rebuild.

Each secret has a resolve time, set with `"resolve"`:

- `create` values go in the container's environment when `dev up` creates the
  container. They are readable through `docker inspect`.
- `up` values are resolved on each `dev up` and kept in a root-only tmpfs store
  in the container, one per workspace. They stay out of `docker inspect`. A
  `dev up` that declares no `up` values clears the workspace's store.
- `exec` values are resolved for each `dev exec`, `dev shell` or ssh session.

Docker Compose takes `up` and `exec` values. It refuses a project `create` value,
because Compose creates containers through `docker compose up`. A base `create`
value becomes `up` with a warning.

See [docs/secrets.md](docs/secrets.md) for the full reference.

## SSH agent relay (`sshAgent.allowRelay` + `sshAgent.relay`)

Off unless two different files agree. The base layer bind-mounts the host's SSH agent socket into the container, which is all Docker Desktop needs. Where that mount does not arrive as a usable socket, `git push` inside the container fails with no key loaded and nothing about the mount says why. OrbStack is the case this was written for; see [Container runtimes](#container-runtimes).

The relay hands whatever runs in the container the ability to sign with the keys in your host agent, so a project cannot turn it on by itself. A project asks:

```json
{
  "sshAgent": { "relay": true }
}
```

and only your own base config, `~/.dev/base/devcontainer.json`, grants it:

```sh
dev base config set sshAgent.allowRelay true
```

A project that asks without the grant gets no relay, and `dev up` says so, naming the file that asked. `dev config set sshAgent.allowRelay` in a project is refused, the way a project-scope `defaultRuntime` is; that refusal guards the CLI only, which is why the permission is read from the base file itself and never from the merged config a project contributes to. `sshAgent.relay` in the base config is a hard error rather than a global on-switch: it would relay for every project on the machine, including ones you have only cloned. `dev config explain` prints the pair as its own block (allowed by, requested by, effective), outside the merged-key table, because the permission never passes through the merge.

With both keys on, `dev up` starts a loopback listener on the host in front of the `$SSH_AUTH_SOCK` of the shell you ran it from, and hands the new container that address plus a token minted for it. Inside the container `/dev/shm/ssh-agent.sock` is still the socket everything signs through, so nothing you run has to know which path it got; the container's relay script connects that socket to the listener instead of to the mounted one. The listener outlives `dev up`, because the container re-dials it on every `git push` and every `ssh`, and `dev down` stops it.

Both keys on is also what adds the `ssh-agent-relay` feature to the image build: a project the base has not allowed does not get the shim baked into its image at all. `dev` carries that feature inside its own binary the way it carries `cmux-agent`, so there is nothing to fetch from a registry and nothing to vendor into a project. Features are baked in at build time, so an existing container needs `dev up --rebuild` to pick this up the first time.

Five gates, and any one of them failing leaves the container on the mount exactly as it is today: the base's `allowRelay`, the project's `relay`, a runtime whose containers can reach the host's loopback at all (Colima's cannot), an `SSH_AUTH_SOCK` in the shell that ran `dev up`, and an agent that answers on it. The `ssh agent` row of `dev status` says which path a running container actually got.

A unix agent socket is protected by file permissions and a TCP port is not, so the listener binds `127.0.0.1` only, and every connection presents its token before a byte reaches the agent.

## SSH server (`sshServer`)

`sshServer` gives each workspace one ssh alias that lands in its running container. Every connection starts its own `sshd -i` over the runtime's exec, so there is no published port, no daemon and nothing listening. It works on Docker, Podman and Apple. It is a generic ssh server: `ssh`, VS Code Remote-SSH, Zed, JetBrains Gateway and T3 Code can all use it.

It is off by default. Turn it on for every container, or in one project:

```sh
dev base config set sshServer.enabled true
```

Unlike `sshAgent.relay`, the base layer may turn it on. The `ssh-server` feature is baked in at build time, so an existing container needs `dev up --rebuild` once. The image needs Debian 12+ or Ubuntu 22.04+ (OpenSSH 8.7).

Add one line to `~/.ssh/config`, at the top and before any `Host` block (an `Include` inside a `Host` block only applies to that host). chezmoi users get it from their dotfiles:

```
Include ~/.dev/ssh/config.d/*
```

`ssh -G <alias>` shows the `proxycommand` when it is wired up.

### What `dev` writes

```
~/.dev/ssh/
  config.d/<hash>            the alias (Host block with a ProxyCommand running `dev ssh-proxy`)
  <hash>/id_ed25519(.pub)    client key (dir 0700, files 0600)
  <hash>/host_ed25519(.pub)  host key
  <hash>/workspace.json      alias, workspace and user
  known_hosts                the host key, under the alias name
```

`dev` generates both keys with `ssh-keygen`. They never go into an image; they reach the container per connection through a 0700 directory in `/dev/shm`. They are not in 1Password because T3 reconnects in the background. The host key is pinned with `StrictHostKeyChecking yes`, so there is no first-use prompt and no warning after a rebuild.

A session sees the env, secrets and ssh agent a `dev exec` gets. A rotated secret needs a reconnect.

### Lifecycle

The alias is `dev-<folder>`, with a hash suffix only on a collision, and it never changes once chosen. It stays while the container exists. `dev down --remove` deletes the alias file, both keys and the `known_hosts` line, but keeps `workspace.json`, so the name stays reserved for this workspace. Turning `sshServer` off removes the alias at the next `dev up`.

A stopped or missing container fails fast with `<alias>: container is not running (run dev up in <workspace>)`. `ssh-proxy` never starts one.

`dev ssh [-- cmd]` is the quick test; it runs `ssh <alias>` through your `~/.ssh/config`, so it needs the `Include` line.

### T3 Code

Add the alias under Settings → Environments → SSH, once per project. A stopped container shows as not connected, and T3 reconnects after `dev up`.

To keep T3's `~/.t3/userdata/environment-id` stable across rebuilds, mount a named volume `dev-t3-${devcontainerId}` on the container's `~/.t3`. Set it up in your base config; `dev` does not. Without it, or after deleting it, a rebuild looks like a different machine to T3 and the environment must be removed and added again.

### Troubleshooting

The `ssh server` row of `dev status` checks that the alias file is there, that `/usr/sbin/sshd` is in the image, and that a real `ssh` round trip through `ssh-proxy` runs `true`. It reads only the alias file, not your `~/.ssh/config`, so use `ssh -G <alias>` to check the `Include` line.

## usher (`usher`)

[usher](https://github.com/MichaelCWarren/usher) is a job queue on the host that containers send their heavy commands through. `usher.enabled` adds its devcontainer feature to the build:

```sh
dev base config set usher.enabled true
```

It is off by default. Like `sshServer`, the base layer may turn it on, and a project's `"usher": {"enabled": false}` turns it off again.

`dev` does not carry this feature. `usherd install` writes it to `~/.usher/feature`, and `dev` builds with that folder, so the feature always matches the usher client you installed. If the key is on and the folder has no `devcontainer-feature.json`, `dev up` and `dev build` stop before they pull or build anything and tell you to run `usherd install --client <path-to-usher-linux-arm64>`. A config that already lists `~/.usher/feature` by absolute path under `features` keeps that entry, and the feature is not added twice.

The feature is baked in at build time, so an existing container needs `dev up --rebuild` once. Upgrading usher rewrites the folder, which changes the project's `devcontainer-lock.json` entry for it on the next build.

## Local `.test` domains

`dev` integrates with [Caddy](https://caddyserver.com/) and dnsmasq to give each project a `.test` hostname (e.g. `appname.test`) so you don't memorize port numbers.

### One-time setup

```sh
brew install dnsmasq
# $(brew --prefix) resolves to /opt/homebrew (Apple Silicon) or /usr/local (Intel)
echo 'address=/.test/127.0.0.1' >> "$(brew --prefix)/etc/dnsmasq.conf"
sudo brew services start dnsmasq
sudo mkdir -p /etc/resolver
echo 'nameserver 127.0.0.1' | sudo tee /etc/resolver/test

brew install caddy
```

`dev` creates `~/.dev/caddy/Caddyfile` on the first `dev up` (with `forwardPorts`) or `dev forward` — you don't need to create it yourself, and the file does not exist before then. From there `dev` reloads Caddy on every change and starts it against that config if it isn't already running. On macOS that auto-start needs no `sudo`: Caddy listens on the wildcard address, which macOS exempts from the reserved-port restriction, so it binds :80/:443 as your own user.

Caddy doesn't survive a reboot, but you don't have to restart it by hand: the next `dev up`/`dev forward` prints `Caddy not running, starting...` and brings it back up unprivileged against `~/.dev/caddy/Caddyfile`. Don't use `brew services start caddy`: that service runs `caddy run --config "$(brew --prefix)/etc/Caddyfile"`, a different file a stock install doesn't create, so it crash-loops under `KeepAlive` and never serves `dev`'s site fragments. If you want Caddy up before the first `dev` command of a session, wait until a `dev up`/`dev forward` has created `~/.dev/caddy/Caddyfile` — an agent pointed at a config that doesn't exist yet fails the same way `brew services` does — then install a per-user `launchd` agent in `~/Library/LaunchAgents/` that runs `caddy run --config /Users/<you>/.dev/caddy/Caddyfile`. Spell that path out in full — `launchd` does not expand `~` in `ProgramArguments` — and keep the agent unprivileged so it shares the same `tls internal` CA your browser already trusts from `dev`'s own auto-start.

After first-time DNS setup, flush your browser/system DNS cache or `.test` may not resolve immediately:

```sh
sudo dscacheutil -flushcache && sudo killall -HUP mDNSResponder
```

### How it works

When you run `dev up` and `forwardPorts` is set in the merged config, `dev` writes a Caddy fragment to `~/.dev/caddy/sites/<appname>.caddy`, signals Caddy to reload, and prints the URL(s):

```sh
dev up
# Container 'vsc-appname-<workspace-hash>' is ready.
#   → https://appname.test → localhost:3000
```

`dev down` removes the fragment and reloads Caddy. The hostname comes from the workspace folder name. Multiple `forwardPorts` get their own subdomains:

| `forwardPorts`   | Hostnames                              |
| ---------------- | -------------------------------------- |
| `[3000]`         | `appname.test`                         |
| `[3000, 8080]`   | `appname.test`, `appname-8080.test`    |

### Naming the hostnames

Port-number hostnames stop reading well once a project runs several services. A `caddy` map in
the merged config names them instead, keyed by **host** port (the side Caddy proxies to, so for
`"3001:3000"` the key is `3001`):

```jsonc
{
  "forwardPorts": [5247, 5163, 5001],
  "caddy": {
    "5247": "chuckos",          // → https://chuckos.test
    "5163": "api.chuckos",      // → https://api.chuckos.test
    "5001": "suggest.chuckos"   // → https://suggest.chuckos.test
  }
}
```

A bare name becomes `<name>.test` and a dotted one becomes a subdomain; the `.test` suffix is
added if you leave it off. Ports you don't name keep the derived `appname.test` /
`appname-<port>.test` form, so naming one service doesn't rename the rest. The key is a dev
extension, not part of the devcontainer spec — VS Code and the reference CLI ignore it. It merges
per port across layers (like `remoteEnv`), so a recipe can name one service without dropping the
names a global template gave the others.

For ad-hoc forwarding (a port not in `forwardPorts`, or a custom subdomain like `admin.appname.test`), use `dev forward`:

```sh
dev forward 3000                            # forward 3000 → 3000
dev forward 8080:3000                       # host 8080 → container 3000
dev forward 3000 --name admin.appname.test  # custom .test subdomain
dev forward 3000 -d                         # run in the background
dev forward 3000 --keepalive 30s
dev forward 3000 --stop                     # stop a forwarder
dev forward 3000 --list                     # list this workspace's forwarders
```

`--name` is used verbatim as the Caddy site hostname, so include the `.test` suffix — a name
without it won't resolve through the dnsmasq `.test` resolver. `--list` reports the workspace's
daemonized (`-d`) forwarders — those are the only ones that record a PID file — but the port
argument is still required by the CLI (it is ignored).

Without `-d`, `dev forward <port>` runs in the foreground and blocks until you `Ctrl-C`, which is
the only way to stop it — only `-d` forwarders record a PID file, so `--stop` can't target a
foreground one. That `Ctrl-C` removes the workspace's whole `.test` fragment, including hostnames
belonging to other forwarders still running on that workspace. To be able to stop an individual
forwarder without disrupting those other sites, start it with `-d` (or `--daemon`) to run it in
the background and later stop it with `dev forward <port> --stop`, which regenerates the fragment
from the remaining forwarders. That regeneration is rebuilt from PID files, so it only sees `-d`
forwarders: start every forwarder on a workspace with `-d` if you want to stop them individually,
because stopping one while a foreground forwarder shares the workspace still drops the foreground
hostname from the fragment. The forwarder pipes traffic through `nc`/`netcat` inside the
container, so the image needs `nc`, `ncat`, or `netcat` installed.

### Caddy config files

| Path                              | Purpose                                 |
| --------------------------------- | --------------------------------------- |
| `~/.dev/caddy/Caddyfile`          | Root config, imports all site fragments |
| `~/.dev/caddy/sites/<name>.caddy` | Per-project fragment, managed by `dev`  |

## cmux status pills

When `dev` runs inside a [cmux](https://cmux.dev) terminal and the `cmux.status` key is on,
`dev up`, `dev build`, and `dev down` show their current phase in the workspace sidebar, and
`dev shell` shows which workspace a shell is attached to. Outside cmux, or with the key off,
nothing changes.

### Turning it on

The key is off unless a layer turns it on. Both `status` and `agent` default to `false`.

```jsonc
// ~/.dev/base/devcontainer.json
{
  "cmux": {
    "status": true
  }
}
```

This is the natural place to turn it on, since the base layer applies to every project (see
[Base config](#base-config)); `cmux` isn't editable through `dev base config set`/`add`, so
open the file with `dev base edit` and add the key by hand.

A project can override just one sub-key:

```jsonc
// .devcontainer/devcontainer.json
{
  "cmux": {
    "status": false
  }
}
```

`cmux` merges per sub-key across layers, the same way `caddy` and `remoteEnv` do, so a
project that names only `status` keeps whatever the base layer set for `agent`. `dev config
explain` reports the origin of each sub-key; look for a line shaped like
`cmux.status = false  <- project`. Like `caddy`, `cmux` is a dev extension, not part of the
devcontainer spec, and VS Code and the reference CLI ignore it.

### What the pills show

`dev up`, `dev build`, and `dev down` all set the same build pill and update it as the
command moves through its phases: pulling or building the image, downloading and building
features, creating and starting the container (or building and starting compose services),
and, under `dev down`, stopping and removing it. The pill clears when the command exits, on
every path including an error, so a failed run never leaves a stale phase on screen.

`dev shell` sets a separate session pill naming the workspace folder and the runtime, and
how many shells are open on it, for example `myapp · docker` for one session or `3 shells ·
myapp · docker` once a second and third are opened. The count comes from the live session
list, so it stays right as shells open and close; `dev exec` runs one-off commands and sets
no pill.
If a shell's process is killed before it can clear its own pill, the next `dev status` on
that workspace recomputes the live count and repaints or clears the pill to match.

A pill only appears when `CMUX_SURFACE_ID` is set, the way cmux marks its own terminals; a
missing or unreachable cmux install never prints a warning, so turning the key on in a base
config is safe even in CI and other terminals that never set it.

### Reporting a container's agent (`cmux.agent`)

`cmux.agent` puts an agent running *inside* the container into the same sidebar. Claude Code
started in a `dev shell` reports its session, its prompts, and its tool use to cmux exactly
as one running on the host would.

One key, and nothing to install or copy:

```json
{
  "cmux": { "agent": true }
}
```

Turning it on is what adds the `cmux-agent` feature to the image build. `dev` carries that
feature inside its own binary and stages it to `~/.dev/features/cmux-agent` when it builds,
so there is nothing to fetch from a registry and nothing to vendor into a project. Upgrading
`dev` upgrades the feature. The feature installs a shim, puts its directory first on `PATH`
for bash and zsh, and adds `uuid-runtime`, which cmux's wrapper needs for the agent's session
id and no Ubuntu image ships.

Features are baked in at build time and `dev up` reuses a running container, so an existing
container needs `dev up --rebuild` to pick this up the first time.

Nothing runs until you open a `dev shell`. That session opens a loopback listener on the
host, lands cmux's own claude wrapper next to the shim, and points the container at both.
The shim forwards each hook to the listener, which runs the real cmux CLI on the host, and
that is the only way to reach cmux at all: its socket refuses any process that did not start
inside one of its terminals, so a container can never be the one talking to it. The listener
carries a per-session token and forwards agent hooks and nothing else — no status, no
notifications — because anything that can reach the host's loopback can reach it.

Requirements, all of which fail silently and leave claude running untouched: Docker (podman
and Apple Containers are not wired up), a Debian or Ubuntu base image, and a `dev shell`
rather than `dev exec`.

**Claude Code only, and not for lack of trying.** cmux supports eighteen agents and ships
wrappers for three, but claude is the only one this can carry. cmux wires claude up by
injecting an inline settings blob whose hook commands travel in argv, so inside the
container they resolve to the shim. Every other agent it supports is wired up by generating
hook scripts on disk and pointing the agent at those paths. Asked for over this relay, that
generation happens on the host, which is both the wrong machine and a change to a machine
this feature deliberately never makes. codex and grok are refused for that reason, along
with every `install`, `uninstall`, and `setup` verb.

## Command reference

```sh
dev init                                     # minimal .devcontainer/ with a Dockerfile
dev new [--template <id>] [--options <k=v>…] # writes .devcontainer/recipe.json from a template

dev build [--tag <t>] [--no-cache] [--buildkit] [--no-base] [--frozen-lockfile]
          [--update-remote-user-uid-default never|on|off]
dev up    [--rebuild] [--no-cache] [--buildkit] [--no-base] [--ports …] [--frozen-lockfile]
          [--update-remote-user-uid-default never|on|off]
          [--secrets <path>] [--secrets-file <path>]
dev down  [--remove]
dev shell [--shell /bin/bash]
dev exec  [-u <user>] [-i] [-t] -- <cmd>…
dev ssh   [-- <cmd>…]   # ssh <alias> for this workspace (needs sshServer.enabled)

dev status [--json]     # containers, sessions, and the runtime section
                        # --json returns {"containers": …, "runtime": …}, not a bare array
dev open   [--insiders]

dev list templates [-q <query>] [--json] [--refresh]
dev list features  [-q <query>] [--json] [--refresh]

dev config set   <property> <value>
dev config add   <property> <value>     # features, forwardPorts, remoteEnv, mounts…
dev config unset <property>
dev config remove <property> <value>
dev config list

dev global new  [--name <n>] [--template <id>]
dev global list
dev global edit <name>
dev global remove <name>
dev global config <name> set|add|unset|remove|list …

dev base new
dev base edit
dev base config set|add|unset|remove|list …

dev forward <port> [--name <host>] [--keepalive <dur>] [-d] [--stop] [--list]

dev vscode repair              # re-link a legacy user-scoped devcontainer.json for VS Code
```

### Global flags

| Flag | Description |
|------|-------------|
| `--workspace <path>` | Override workspace directory (default: `.`) |
| `--runtime <runtime>` | Override container runtime (`docker`, `podman`, `apple`) |
| `-v`, `-vv`, `-vvv` | Increase verbosity |

## Building from source

```sh
cargo build --release
# binary at target/release/dev
```

The Apple Containers runtime is opt-in — macOS only, and only when built with `--features apple` (needs `protoc` on `PATH`; see [CONTRIBUTING.md](CONTRIBUTING.md#development) for prerequisites):

```sh
cargo build --release --features apple
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for test, lint, and style gates.

## License

See [LICENSE](LICENSE).
