# Project Commands
- Install: `cargo build`
- Build: `cargo build --release`
- Test: `cargo test`
- Lint: `cargo clippy --all-targets -- -D warnings`
- Format check: `cargo fmt --all --check`
- Typecheck: `cargo check`

# Non-Negotiables
- Do not add new dependencies without a strong reason
- Always include verification steps after code changes
- Run tests before marking any task complete

# Common Mistakes
- (add rules here as you discover repeated issues)

# Learnings
- The `devcontainer` crate's tests are all in-file `#[cfg(test)] mod tests`; it has no `tests/`
  directory (the vendored `crates/buildkit-client-patch` is the exception).
- Anything that reads `~/.dev` has an `*_in` variant taking a `&DevHome` (defined in
  `src/util/paths.rs`); test against those with `DevHome::at(tmp)` rather than the
  `current()`-based wrappers.
- In `src/devcontainer/merge.rs`, array merge strategy is split: `forwardPorts`/`mounts`
  concatenate with dedup (`merge_array`), but `runArgs` concatenates **without** dedup
  (`merge_array_concat`) because repeated flags like `--env-file` are legitimate and
  order matters. Don't move `runArgs` back into the dedup path.
- `runArgs` is translated in `src/devcontainer/run_args.rs` (supported create-time subset:
  env file/env flags plus `--cap-add`, `--security-opt`, `--userns`, `--memory`/`-m`,
  `--memory-swap`, `--privileged`, `--init`; sizes in `run_args/memory.rs`, a go-units
  port plus the daemon's create checks) and applied in `src/commands/up.rs` before container
  creation. Every other flag is rejected before side effects. Docker/Podman use the shared
  bollard create body. `ResolvedRunArgs::runtime_options` is the one list of non-env options:
  Apple rejects whatever it returns, and create stores it in the `dev.run-args-options` label
  that reuse compares (never the daemon's inspect values, which it rewrites). A new field must
  be sorted in there. Compose
  rejects project-declared `runArgs` but ignores inherited lower-layer `runArgs`.
  `extra_args` on `ContainerConfig` is now always empty (kept for struct compatibility).
- Feature contributions (mounts, entrypoints, capabilities, hooks) round-trip through the
  image's `devcontainer.metadata` label: written by `build_metadata_label`, recovered on the
  cache-hit path by `features_from_metadata` (both `src/devcontainer/features.rs`). The label's
  Dockerfile escaping must be `\$` — `$$` is Compose syntax and Docker's builder strips the
  dollar, corrupting `${devcontainerId}` mounts.
- The `ssh-server` feature deletes `/etc/ssh/ssh_host_*` inside its own `install.sh`, because a
  separate `RUN` would leave the keys in a layer. `installsAfter` matches exact resolved ids,
  which is why the embedded features declare none. Its OpenSSH 8.7 gate exists because session
  env travels as `SetEnv`.
- `sshServer` (`src/ssh_server.rs`, `src/ssh_server/`) is a `MAP_FIELDS` key the base layer may
  enable, so do not copy `reject_base_relay_key`. `dev up` writes `~/.dev/ssh/config.d/<hash>`
  (`ProxyCommand ... ssh-proxy --workspace-hash`); `workspace.json` survives `down --remove` so
  the alias name stays stable, because a saved T3 environment survives it too. `dev up` prints
  no T3 hint; that was removed on purpose.
- sshd builds a fresh environment, so ssh-proxy carries the session env as one `SetEnv` line in
  its `/dev/shm` sshd config (`sshd_config.rs`); env on the exec never reaches the session.
  `StrictModes no` is needed because `/dev/shm` is 1777. Keep sshd's stderr out of the raw exec's
  stdout or the protocol corrupts. ssh-proxy never starts a container (exit 255 at once).
- The `/dev/shm` session dir (host key, secrets) is removed only by the container shell's own
  trap, never from the host: an exec outlives the host process that started it, so host-side
  `rm` races setup however it is timed. Three review rounds proved that. sshd runs backgrounded
  plus `wait` because a trapped signal does not interrupt a foreground child. The traps go in
  before `mkdir` (dash and busybox ash die of an untrapped signal without running the EXIT trap),
  with a `made` flag so a pre-existing dir is never removed, and `stop` kills `$!`, never a pid
  assigned after the fork. When ssh-proxy
  dies the runtime closes the exec's stdin and sshd's EOF ends the session.
- `session_secrets` (`src/commands/exec.rs`) resolves only `exec` entries for exec, shell and
  ssh-proxy. It reads `up` from the store and leaves `create` to the container env. The store
  (`up_store.rs`) is one child per workspace hash under a root-owned 0700 `/dev/shm/dev-secrets`,
  written only by `dev up` through a root exec's env and refused off tmpfs. Every rename happens
  inside that parent: a rename straight into world-writable `/dev/shm` follows a planted symlink.
  A missing `up` key says run `dev up`; a provider fallback brings back a prompt per session.
- The secret fallback store (`src/devcontainer/secrets/fallback.rs`) is a dev-owned keychain file,
  never the login keychain: that one locks with the screen and every `security` call against it
  prompts. Never pass `-T` or `-A` on update. Values and the keychain password go only over
  `security -i`'s stdin, never argv.
- The `ssh server` row of `dev status` runs host `ssh -F <alias file>`, never the user's
  `~/.ssh/config`, so it does not prove the `Include` line exists. It is the last row, after
  cmux relay. T3's `dev-t3-${devcontainerId}` volume lives in the user's base config, not `dev`.
- `merge_layer_tracked`/`Provenance` in `src/devcontainer/merge.rs` IS the production merge
  (`dev config explain` records origins through it); the untracked `merge_layer(s)` wrappers are
  `#[cfg(test)]` reference implementations. Instrument new merge strategies there or explain drifts.
- `feature_image_tag` hashes a `TAG_FORMAT` constant (src/devcontainer/features.rs). Bump it
  whenever the generated Dockerfile or label encoding changes shape, so images cached under the
  old scheme stop being cache hits; prune then sweeps them as superseded. A pure reordering of
  content-equivalent output does not need a bump; a change to what install scripts receive does.
  `build_input_fingerprint_is_stable` (a golden sha256 over the generated Dockerfile plus every
  staged tar) fails whenever that output changes, which is the prompt to make the call.
- The generated Dockerfile must be byte-identical between processes or Docker's layer cache
  misses and every feature reinstalls. Config's `features` map and `containerEnv` are `HashMap`s,
  so anything baked into the image goes through a sorted view: `order_features` sorts by feature
  id (the one choke point every build path calls), `ResolvedFeature.container_env` is a
  `BTreeMap`, and `build_metadata_label` routes config env maps through `sorted_env_value`.
  serde_json's `preserve_order` feature is on, so `to_value(&hashmap)` is NOT sorted any more.
  The build context carries the same requirement: `create_tar` (src/devcontainer/features.rs)
  builds tar headers by hand, zeroing mtime/uid/gid, sorting entries by name and masking modes
  to `& 0o755`, because `ADD {i}.tar` is a cache key and cmux-agent, always feature 0, is
  rewritten on every run. Don't go back to `append_path_with_name`/`append_dir_all`, and keep
  following symlinks and emitting directory headers: a feature's own files are what install.sh
  reads, so a dropped entry is a build that fails inside the container. Masked modes mean the
  source mode has to be deliberate rather than the umask's, which is why `stage_feature_in`
  chmods what it writes and the test trees set every mode by hand.
- `resolve_depends_on` (src/devcontainer/features.rs) records `install_after` edges in a
  pass over the whole closure, after the discovery queue drains. Recording them during the
  drain loses any edge whose dependent is discovered after the dependency was popped, which
  can install a feature before the one it dependsOn. Keep edge recording out of that loop.
- Feature options exported into the RUN step are the project's values merged over the defaults
  in the feature's own `devcontainer-feature.json` (`ResolvedFeature.option_defaults`), per the
  spec. Exporting only what the project named leaves scripts that don't self-default with empty
  options.
- `BollardRuntime::build_image` buffers the build output tail when `-v` is off and dumps it on
  every error path, so a failing feature install.sh is not reported as a bare exit code. Keep new
  error returns in that loop going through `dump_build_tail`. The Apple runtime builds through the
  external `apple_container` crate and has no equivalent.
- Lifecycle hooks are split by moment in `src/devcontainer/lifecycle.rs`: `run_create_hooks`
  (onCreate/updateContent/postCreate/postStart) versus `run_start_hooks` (postStart only).
  Pick by whether the container already existed — never re-run create-time hooks on reuse.
  Compose has no reuse branch of its own, so `run_compose` probes `compose ps -q` before
  `compose up` and feeds `compose_hooks_owed` in `src/commands/up.rs`.
- `relay_terminal` (`src/runtime/terminal_relay.rs`) is the single place `dev shell` rewrites
  keystrokes on the way into a container, on every runtime (`KeyHandling::Raw` is how `dev exec -it` uses it without rewriting), calling `terminal_input.rs` (splits
  bracketed pastes from keys, rewrites Shift+Enter) and `paste_bridge.rs` (copies a pasted host
  file into `/tmp/dev-paste` over the session's `SessionPeer`). Docker relays a bollard exec
  stream; Podman and Apple relay a dev-owned pty whose slave the runtime's own process gets.
  Only a file that exists on the host running `dev`, under home or a temp dir, is touched,
  which is what lets cmux's ssh upload chain into it. A new runtime's interactive path goes
  through `relay_terminal` and implements `SessionPeer`; nothing hands the host's tty
  descriptors to a runtime any more.
- cmux status is opt-in via the `cmux` config key (`cmux.status`, a `MAP_FIELDS` entry), also
  gated on `CMUX_SURFACE_ID`; without both, output is unchanged. `src/cmux.rs` is the
  module, `StatusGuard` clears the pill on drop.
- `cmux.agent` reports a container-side agent's hooks, through `src/cmux/agent.rs` (host
  loopback listener, per-session token, `verb_allowed` allowlist) plus the `cmux-agent`
  feature in `features/cmux-agent/` (the container's shim and its PATH entry). Three gates,
  all in `start_agent_relay` (`src/commands/shell.rs`): the key, `cmux.available()`, and the
  shim probed in the container. Docker only.
- The feature is not referenced by path or registry. Its files are `include_str!`d into the
  binary (`FEATURE_FILES`), staged to `~/.dev/features/cmux-agent` by `stage_feature_in`, and
  injected by `resolve_features_in` when `cmux.agent` is on. `dev` installs as a bare binary,
  so a feature living only in the repo would be a feature nobody has. Edit
  `features/cmux-agent/`; a test asserts the embedded copy matches it byte for byte. The relay is the only way in: cmux's socket
  authorizes by process ancestry, so a container can never be its peer, however the socket
  is mounted or credentialed.
- The shim is bash, not a binary, and that is deliberate. A stock Ubuntu image has no `nc`,
  `socat`, `python3`, `curl`, or `wget`, but bash's own `/dev/tcp` redirection works and
  `perl` (Essential on Debian) creates the socket inode the cmux wrapper's `-S` test wants.
  Every binary-shaped delivery needs apt for a fetcher first, so it costs strictly more.
  `.workflow/cmux-integration/blueprint/agent-relay-findings.md` argued for a musl binary
  and a CI job to build it; that premise did not survive the probe.
- Ubuntu's zsh reads none of `/etc/profile.d`, and `resolve_shell` prefers `/bin/zsh`, so a
  feature that puts something on `PATH` must write `/etc/zsh/zshenv` as well or the common
  case is unwired.
- Bump `PROTOCOL` in `src/cmux/agent.rs` and the shim's own constant together. A shim baked
  into an older image is refused rather than half-understood, and the wrapper reads the
  refusal as "no cmux".
- The relay reports and never writes, and `WRITE_VERBS` (`src/cmux/agent.rs`) enforces that
  by name ahead of the shape check, because `install` is a valid-looking event name.
  `cmux hooks <agent> install|uninstall|setup` and codex's `inject-args` all generate files
  in the home of whichever machine runs the CLI, which here is the host. Verified: probing
  `inject-args` through the relay created `~/.cmux/hooks/cmux-codex-hook-*.sh` on the host
  and returned argv naming those host paths.
- That is also why claude is the only agent supported, though cmux ships three wrappers.
  claude's hooks travel inline in a `--settings` blob and resolve to the shim inside the
  container; codex and grok are wired up through generated files instead, so neither can
  work over a relay no matter how the allowlist is widened.
- The shim reads stdin only for a non-`ping` verb with a non-tty stdin. cmux's codex wrapper
  invokes the CLI with the caller's stdin still attached, and a blind `cat` there hangs the
  agent's launch until the read times out.
- A function is threaded only if nothing it calls reaches for ambient state itself. Taking a
  `&DevHome` is not enough: `down::run_with_runtime` took one and still called
  `DevHome::current()` inside the test seam, so four tests read live `~/.dev/ssh-relay` state
  and could signal a real pid; `prune::keep_set` took one for the config while
  `resolve_features` re-derived a relay permission from `current()`, making a computed image
  tag depend on the developer's own base config. Production was right in both, only the tests
  read the real home, so neither surfaced as a failure. The rule generalizes past `DevHome` —
  `wanted_endpoint_from` exists as a seam beside `wanted_endpoint` because `SSH_AUTH_SOCK` had
  the same shape. Check the call tree, not the signature.
- `usher.enabled` builds with `~/.usher/feature`, which `usherd install` writes; `dev` embeds no
  copy. Files outside `~/.dev` go through `DevHome` too (`usher_feature_dir`): `DevHome::at(root)`
  makes `root` the user home as well, so tests never read the real `~/.usher`. `dev up` checks the
  folder early because `resolve_features_in` runs after a rebuild has removed the old container.
- Under `#[cfg(test)]`, `DevHome::current()` panics. Before that guard, `up.rs` helpers went
  through `run_with_runtime` (real home, `with_builtins`), and once the user's base declared an
  `op` secret every `cargo test` raised Touch ID prompts. Never weaken the guard to pass a test;
  route it through `DevHome::at` and a fake-only registry. The stop hook also puts a failing `op`
  first on PATH (`.claude/hooks/no-provider-bin`).
- Fail-proof a test by DELETING the mechanism it covers and re-running, not by inverting its
  assertion. Inverting proves the assertion is wired to something; deleting proves it is wired
  to the right thing. Four ways a test here passed while proving nothing, all caught this way:
  the assertion holds with the mechanism gone (a timeout test whose expected values are the
  same whether the timeout fires or the call errors); it reads a `Copy` value nothing above it
  mutated; the fixture is derived from the constant it constrains (`with_delay(BUDGET / 2)`),
  so moving the constant cannot fail it; and a whole commit's worth of mechanisms verified once
  by hand with throwaway probes that were never committed. For that last one the check is
  `git checkout <parent> -- <file>` keeping the tests, then run the suite: if it passes, the
  change is untested however carefully it was verified. Where a test has two assertions, no-op
  each in turn — one that can never fire is half a test wearing a disguise.
- Exhaustiveness is not a guard. Deleting a match arm fails to compile, but *replacing* it with
  the wrong behavior compiles clean and stays green. The compiler guards that a decision is
  made, not which one.
- `#[tokio::test(start_paused = true)]` auto-advance does not wait for pending IO. A test
  driving two sequential timeouts sees the clock jump to the second deadline before the first
  exchange completes, so a live fake times out too. Where the test controls the delay, register
  the timer before the runtime first idles (take the delay before `accept`). Where it does not,
  split into one test per fact. Any test whose subject is a timeout must pin elapsed VIRTUAL
  time; asserting only the outcome passes with the timeout deleted.
- Run the Linux suite on Apple silicon natively: `docker run --rm --platform linux/arm64
  -v "$PWD":/src -w /src rust:1.98-bookworm cargo test`. Under x86_64 emulation (seen with
  Rosetta) a spawn whose `execve` fails comes back as a child exiting 127, so the spawn-error
  tests in `providers/exec.rs` and `providers/plugin.rs` fail with "exit 127", and an emulated
  `dev` loses its "not on PATH" and `chmod +x` hints the same way. Building the x86_64 release
  under emulation is unaffected; only its test results mislead.
- A test that execs a file it wrote must write it with `util::fs::plant` or `plant_script`,
  never `std::fs::write` plus `set_permissions`. A write descriptor in the test process leaks
  into any child a parallel test forks, and Linux refuses to exec the file until that child
  execs (ETXTBSY), so the in-process version fails a few percent of Linux runs.

## Maintaining this file

Keep this file for knowledge useful to almost every future agent session in this project.
Do not repeat what the codebase already shows; point to the authoritative file or command instead.
Prefer rewriting or pruning existing entries over appending new ones.
When updating this file, preserve this bar for all agents and keep entries concise.
