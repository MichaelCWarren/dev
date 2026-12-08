//! The fallback store over `/usr/bin/security -i`.
//!
//! Commands go to `security` on STDIN, so neither the keychain password nor a
//! value is ever on an argv. Values are written as `-X <hex>`, so no quoting
//! can mangle them, and an empty one as `-w ""`. One `security` process
//! serves a whole batch.

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use super::permissions::{check_all, ensure_secrets_dir};
use super::{
    FallbackError, FallbackFut, FallbackKey, FallbackStore, Loaded, SaveOutcome, SavedSecret,
};
use crate::devcontainer::secrets::SecretValue;
use crate::devcontainer::secrets::providers::keychain::password_from_stderr;
use crate::util::fs::{LockWait, lock_file, write_private_file};
use crate::util::paths::DevHome;

const SERVICE: &str = "dev-secret-fallback";
const SECURITY_BUDGET: Duration = Duration::from_secs(10);
const LOCK_WAIT: Duration = Duration::from_secs(10);
const LOCK_POLL: Duration = Duration::from_millis(50);
/// `security -i` cuts a line at 4096 bytes and runs the rest as a command of
/// its own, so a longer `add-generic-password` line is never sent.
const MAX_LINE_BYTES: usize = 4000;
const PASSWORD_HEX_LEN: usize = 64;
/// The comment on an item that stands for "nothing saved".
const SUPERSEDED: &str = "superseded";

/// What one `security -i` run left behind. No `Debug`: stdout may echo input.
pub(crate) struct ShellOutput {
    pub(crate) code: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// Runs one `security -i` script. The script is a [`SecretValue`] because it
/// carries the password and the values, and there is no argv parameter, which
/// is what keeps them off one.
pub(crate) trait SecurityShell: Send + Sync {
    fn run<'a>(&'a self, script: &'a SecretValue) -> FallbackFut<'a, ShellOutput>;
}

#[cfg(target_os = "macos")]
pub(crate) struct SecurityCommand;

#[cfg(target_os = "macos")]
impl SecurityShell for SecurityCommand {
    fn run<'a>(&'a self, script: &'a SecretValue) -> FallbackFut<'a, ShellOutput> {
        use crate::devcontainer::secrets::providers::keychain::SECURITY_BIN;
        use crate::util::process::{Bounded, output_within_input};

        Box::pin(async move {
            let mut command = tokio::process::Command::new(SECURITY_BIN);
            command.arg("-i");
            let bounded = output_within_input(
                command,
                script.expose().as_bytes().to_vec(),
                SECURITY_BUDGET,
                Duration::from_secs(1),
                std::future::pending(),
            )
            .await
            .map_err(FallbackError::Spawn)?;
            match bounded {
                Bounded::Exited(output) => Ok(ShellOutput {
                    code: output.status.code(),
                    stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                }),
                Bounded::TimedOut => Err(FallbackError::TimedOut),
                Bounded::Interrupted(_) => {
                    Err(FallbackError::Spawn(std::io::Error::other("interrupted")))
                }
            }
        })
    }
}

pub(crate) struct KeychainFileStore {
    home: DevHome,
    runner: Box<dyn SecurityShell>,
    uid: u32,
}

impl KeychainFileStore {
    /// `uid` is the owner every path must have, the user's own in production.
    pub(crate) fn new(home: DevHome, runner: Box<dyn SecurityShell>, uid: u32) -> Self {
        KeychainFileStore { home, runner, uid }
    }

    async fn save_batch(
        &self,
        entries: &[(FallbackKey, SecretValue)],
        saved_at: u64,
    ) -> Result<SaveOutcome, FallbackError> {
        let keychain = self.home.secret_fallback_keychain();
        let quoted = quoted_path(&keychain)?;
        let (lines, too_long) = add_lines(entries, saved_at, &quoted);
        let only_markers = too_long.len() == lines.len();
        let mut notes = Vec::new();
        check_all(&self.home, self.uid, &mut notes)?;
        if only_markers && is_missing(&keychain) {
            // Superseded markers clear older copies, and there are none yet.
            return Ok(SaveOutcome { notes, too_long });
        }
        ensure_secrets_dir(&self.home)?;
        let _lock = self.acquire_lock().await?;
        check_all(&self.home, self.uid, &mut notes)?;
        let (mut script, created) = self.save_prelude(&keychain, &quoted)?;
        script.extend(lines);
        let saved = self.run_save(script, &keychain).await;
        // A run that created the keychain and then failed still leaves the
        // file behind, at the umask's mode. The save's own error goes first:
        // it is the cause when the file was never made.
        let tightened = if created {
            tighten_new_keychain(&keychain)
        } else {
            Ok(())
        };
        saved?;
        tightened?;
        check_all(&self.home, self.uid, &mut notes)?;
        Ok(SaveOutcome { notes, too_long })
    }

    async fn run_save(&self, script: Vec<String>, keychain: &Path) -> Result<(), FallbackError> {
        let output = self.run_script(script).await?;
        check_save_output(&output, keychain)
    }

    /// Unlocks an existing keychain, or creates one, saying which. A new
    /// password is on disk before `security` runs, so a keychain can never
    /// exist without it.
    fn save_prelude(
        &self,
        keychain: &Path,
        quoted: &str,
    ) -> Result<(Vec<String>, bool), FallbackError> {
        if std::fs::symlink_metadata(keychain).is_ok() {
            let password = self.read_password()?;
            return Ok((vec![unlock_line(&password, quoted)], false));
        }
        let password = new_password()?;
        let path = self.home.secret_fallback_password();
        write_private_file(&path, password.as_bytes())
            .map_err(|source| FallbackError::Io { path, source })?;
        let lines = vec![
            format!("create-keychain -p {password} {quoted}"),
            format!("set-keychain-settings {quoted}"),
        ];
        Ok((lines, true))
    }

    async fn load_batch(&self, keys: &[FallbackKey]) -> Result<Loaded, FallbackError> {
        let keychain = self.home.secret_fallback_keychain();
        let quoted = quoted_path(&keychain)?;
        let mut notes = Vec::new();
        check_all(&self.home, self.uid, &mut notes)?;
        if is_missing(&keychain) {
            return Ok(Loaded {
                found: BTreeMap::new(),
                notes,
            });
        }
        let password = self.read_password()?;
        let mut script = vec![unlock_line(&password, &quoted)];
        script.extend(keys.iter().map(|key| find_line(key, &quoted)));
        let output = self.run_script(script).await?;
        let mut loaded = parse_load(&output, keys)?;
        notes.append(&mut loaded.notes);
        loaded.notes = notes;
        Ok(loaded)
    }

    /// The bound holds for any runner, so a fake can be tested against it.
    async fn run_script(&self, lines: Vec<String>) -> Result<ShellOutput, FallbackError> {
        let script = SecretValue::new(lines.join("\n") + "\n");
        match tokio::time::timeout(SECURITY_BUDGET, self.runner.run(&script)).await {
            Ok(result) => result,
            Err(_) => Err(FallbackError::TimedOut),
        }
    }

    /// Polled rather than blocked on, so the async thread is never parked in
    /// `flock`.
    async fn acquire_lock(&self) -> Result<std::fs::File, FallbackError> {
        let path = self.home.secret_fallback_lock();
        let polls = LOCK_WAIT.as_millis() / LOCK_POLL.as_millis();
        for _ in 0..=polls {
            match lock_file(&path, LockWait::NonBlocking) {
                Ok(Some(file)) => return Ok(file),
                Ok(None) => tokio::time::sleep(LOCK_POLL).await,
                Err(error) => return Err(lock_error(path, &error)),
            }
        }
        Err(FallbackError::LockTimeout { path })
    }

    fn read_password(&self) -> Result<String, FallbackError> {
        let path = self.home.secret_fallback_password();
        let reason = "the keychain's password file is missing or unreadable; remove the \
                      keychain file to start over";
        let unavailable = |path: &Path| FallbackError::Unavailable {
            path: path.to_path_buf(),
            reason: reason.to_string(),
        };
        let password = match std::fs::read_to_string(&path) {
            Ok(password) => password,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(unavailable(&self.home.secret_fallback_keychain()));
            }
            Err(source) => return Err(FallbackError::Io { path, source }),
        };
        let well_formed =
            password.len() == PASSWORD_HEX_LEN && password.bytes().all(|b| b.is_ascii_hexdigit());
        if well_formed {
            Ok(password)
        } else {
            Err(unavailable(&self.home.secret_fallback_keychain()))
        }
    }
}

impl FallbackStore for KeychainFileStore {
    fn save<'a>(
        &'a self,
        entries: &'a [(FallbackKey, SecretValue)],
        saved_at: u64,
    ) -> FallbackFut<'a, SaveOutcome> {
        if entries.is_empty() {
            return Box::pin(async { Ok(SaveOutcome::default()) });
        }
        Box::pin(self.save_batch(entries, saved_at))
    }

    fn load<'a>(&'a self, keys: &'a [FallbackKey]) -> FallbackFut<'a, Loaded> {
        if keys.is_empty() {
            return Box::pin(async { Ok(Loaded::default()) });
        }
        Box::pin(self.load_batch(keys))
    }
}

fn lock_error(path: std::path::PathBuf, error: &anyhow::Error) -> FallbackError {
    let kind = error
        .root_cause()
        .downcast_ref::<std::io::Error>()
        .map_or(std::io::ErrorKind::Other, std::io::Error::kind);
    FallbackError::Io {
        path,
        source: std::io::Error::from(kind),
    }
}

fn is_missing(path: &Path) -> bool {
    matches!(std::fs::symlink_metadata(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

/// The keychain path as it is written into a script: double-quoted, and only
/// when nothing in it would end the quote or the line.
fn quoted_path(path: &Path) -> Result<String, FallbackError> {
    let unavailable = |reason: &str| FallbackError::Unavailable {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    };
    let text = path
        .to_str()
        .ok_or_else(|| unavailable("its path is not UTF-8"))?;
    if text
        .chars()
        .any(|c| c == '"' || c == '\\' || c.is_control())
    {
        return Err(unavailable(
            "its path holds a quote, a backslash or a control character",
        ));
    }
    Ok(format!("\"{text}\""))
}

/// `create-keychain` leaves the file at the umask's mode (0644 under 022), and
/// later writes keep whatever mode it has. Dev just made it, so this is set up
/// rather than a repair, and says nothing. Anything but a regular file (a
/// symlink included, since `chmod` would follow it) is left for `check_all`.
fn tighten_new_keychain(keychain: &Path) -> Result<(), FallbackError> {
    let io_error = |source| FallbackError::Io {
        path: keychain.to_path_buf(),
        source,
    };
    let metadata = std::fs::symlink_metadata(keychain).map_err(io_error)?;
    if !metadata.file_type().is_file() {
        return Ok(());
    }
    std::fs::set_permissions(keychain, std::fs::Permissions::from_mode(0o600)).map_err(io_error)
}

fn new_password() -> Result<String, FallbackError> {
    crate::util::token::mint_token().ok_or_else(|| FallbackError::Io {
        path: std::path::PathBuf::from("/dev/urandom"),
        source: std::io::Error::other("could not read random bytes"),
    })
}

fn unlock_line(password: &str, quoted: &str) -> String {
    format!("unlock-keychain -p {password} {quoted}")
}

fn find_line(key: &FallbackKey, quoted: &str) -> String {
    format!(
        "find-generic-password -a {} -s {SERVICE} -g {quoted}",
        key.as_str()
    )
}

/// An empty value hex-encodes to nothing, which would leave `-X` to take the
/// keychain path as its value, so it goes as `-w ""`, which carries no secret.
fn add_line(key: &FallbackKey, value: &SecretValue, saved_at: u64, quoted: &str) -> String {
    let password = match value.expose() {
        "" => "-w \"\"".to_string(),
        text => format!("-X {}", hex::encode(text)),
    };
    item_line(key, &format!("saved-at={saved_at}"), &password, quoted)
}

/// Overwrites a key's saved copy with one that loads as absent. Deleting it
/// instead would trip [`check_save_output`]: `delete-generic-password` writes
/// to stderr whether or not the item exists.
fn superseded_line(key: &FallbackKey, quoted: &str) -> String {
    item_line(key, SUPERSEDED, "-w \"\"", quoted)
}

fn item_line(key: &FallbackKey, comment: &str, password: &str, quoted: &str) -> String {
    format!(
        "add-generic-password -U -a {} -s {SERVICE} -j {comment} {password} {quoted}",
        key.as_str(),
    )
}

/// One line per entry, and the key of each whose value did not fit.
fn add_lines(
    entries: &[(FallbackKey, SecretValue)],
    saved_at: u64,
    quoted: &str,
) -> (Vec<String>, Vec<FallbackKey>) {
    let mut lines = Vec::new();
    let mut too_long = Vec::new();
    for (key, value) in entries {
        // The saved copy for a key is always the last value the provider
        // resolved for it, or absent. So an empty value is saved too, and a
        // value too long to send clears the older copy rather than leaving it
        // to be served in an outage.
        let line = add_line(key, value, saved_at, quoted);
        if line.len() > MAX_LINE_BYTES {
            too_long.push(key.clone());
            lines.push(superseded_line(key, quoted));
        } else {
            lines.push(line);
        }
    }
    (lines, too_long)
}

/// A silent exit 0 is what a good save looks like, so anything else is
/// refused. Counts and codes only: the text may echo a value.
fn check_save_output(output: &ShellOutput, keychain: &Path) -> Result<(), FallbackError> {
    let failed = |detail: String| FallbackError::Security {
        action: "save",
        detail,
    };
    let stderr_lines = output.stderr.lines().count();
    if stderr_lines > 0 {
        return Err(failed(format!("{stderr_lines} lines on stderr")));
    }
    if output.code != Some(0) {
        return Err(failed(describe_code(output.code)));
    }
    if std::fs::symlink_metadata(keychain).is_err() {
        return Err(failed("the keychain file was not created".to_string()));
    }
    Ok(())
}

fn describe_code(code: Option<i32>) -> String {
    match code {
        Some(code) => format!("exit code {code}"),
        None => "ended by a signal".to_string(),
    }
}

fn load_failed(detail: &str) -> FallbackError {
    FallbackError::Security {
        action: "load",
        detail: detail.to_string(),
    }
}

/// One item `find-generic-password -g` described on stdout.
struct Block {
    account: Option<String>,
    saved_at: Option<u64>,
    superseded: bool,
}

/// Matches stdout's item blocks to stderr's `password: ` lines, in order. A
/// superseded item is absent, silently, as if nothing had been saved.
/// Pure: no I/O, and nothing here panics on odd output.
fn parse_load(output: &ShellOutput, keys: &[FallbackKey]) -> Result<Loaded, FallbackError> {
    check_unlock_and_finds(&output.stderr)?;
    let blocks = parse_blocks(&output.stdout);
    let passwords: Vec<&str> = output
        .stderr
        .lines()
        .filter(|line| line.starts_with("password: "))
        .collect();
    if blocks.len() != passwords.len() {
        return Err(load_failed("unexpected output"));
    }
    let mut loaded = Loaded::default();
    for (block, line) in blocks.iter().zip(passwords) {
        let key = block
            .account
            .as_deref()
            .and_then(|account| keys.iter().find(|key| key.as_str() == account))
            .ok_or_else(|| load_failed("unexpected output"))?;
        if block.superseded {
            continue;
        }
        match (block.saved_at, password_from_stderr(line, SERVICE)) {
            (Some(saved_at), Ok(value)) => {
                loaded
                    .found
                    .insert(key.clone(), SavedSecret { value, saved_at });
            }
            (None, _) => loaded
                .notes
                .push("A saved fallback has no readable saved-at time, so it was not used.".into()),
            (_, Err(reason)) => loaded
                .notes
                .push(format!("A saved fallback could not be read: {reason}")),
        }
    }
    Ok(loaded)
}

/// A wrong password leaves exit status and stdout looking like "nothing
/// found", and only stderr says otherwise. So does a find that failed for any
/// reason but a missing item (-25300), such as a keychain that stayed locked.
fn check_unlock_and_finds(stderr: &str) -> Result<(), FallbackError> {
    for line in stderr.lines() {
        if line.starts_with("unlock-keychain: returned") {
            return Err(load_failed("the keychain would not unlock"));
        }
        let find_failed = line.starts_with("find-generic-password: returned")
            && !line.ends_with("returned -25300");
        if find_failed {
            return Err(load_failed("a lookup failed"));
        }
    }
    Ok(())
}

fn parse_blocks(stdout: &str) -> Vec<Block> {
    let mut blocks: Vec<Block> = Vec::new();
    for line in stdout.lines() {
        if line.starts_with("keychain: ") {
            blocks.push(Block {
                account: None,
                saved_at: None,
                superseded: false,
            });
        } else if let Some(block) = blocks.last_mut() {
            if let Some(account) = blob_attribute(line, "acct") {
                block.account = Some(account.to_string());
            } else if let Some(comment) = blob_attribute(line, "icmt") {
                block.superseded = comment == SUPERSEDED;
                block.saved_at = comment
                    .strip_prefix("saved-at=")
                    .and_then(|seconds| seconds.parse().ok());
            }
        }
    }
    blocks
}

/// The quoted text of a `"<name>"<blob>="<text>"` attribute line.
fn blob_attribute<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.trim_start()
        .strip_prefix('"')?
        .strip_prefix(name)?
        .strip_prefix("\"<blob>=\"")?
        .strip_suffix('"')
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use tokio::time::Instant;

    use super::*;
    use crate::devcontainer::secrets::fallback::fallback_key;
    use crate::devcontainer::secrets::provider::{FakeProvider, PluginPath, ProviderRegistry};
    use crate::devcontainer::secrets::reference::SecretRef;
    use crate::util::fs::lock_file;

    const PASSWORD: &str = "abababababababababababababababababababababababababababababababab";
    const MARKER: &str = "STDERR-MARKER";

    /// Scripted answers, and the scripts the store sent. When `creates` is set
    /// a call also makes that file at 0644, as a successful `create-keychain`
    /// does under a 022 umask. Locks are released before the future is built
    /// so it stays `Send`.
    struct FakeShell {
        answers: Mutex<VecDeque<Result<ShellOutput, FallbackError>>>,
        scripts: Mutex<Vec<String>>,
        creates: Option<PathBuf>,
    }

    impl FakeShell {
        fn new(answers: Vec<Result<ShellOutput, FallbackError>>) -> Arc<Self> {
            Arc::new(FakeShell {
                answers: Mutex::new(answers.into()),
                scripts: Mutex::new(Vec::new()),
                creates: None,
            })
        }

        fn creating(path: PathBuf) -> Arc<Self> {
            Arc::new(FakeShell {
                answers: Mutex::new(vec![Ok(silent())].into()),
                scripts: Mutex::new(Vec::new()),
                creates: Some(path),
            })
        }

        fn scripts(&self) -> Vec<String> {
            self.scripts.lock().unwrap().clone()
        }
    }

    impl SecurityShell for Arc<FakeShell> {
        fn run<'a>(&'a self, script: &'a SecretValue) -> FallbackFut<'a, ShellOutput> {
            self.scripts
                .lock()
                .unwrap()
                .push(script.expose().to_string());
            let answer = self
                .answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("unscripted `security` invocation");
            if let Some(path) = &self.creates {
                std::fs::write(path, b"keychain").unwrap();
                set_mode(path, 0o644);
            }
            Box::pin(async move { answer })
        }
    }

    struct HangingShell;

    impl SecurityShell for HangingShell {
        fn run<'a>(&'a self, _script: &'a SecretValue) -> FallbackFut<'a, ShellOutput> {
            Box::pin(std::future::pending())
        }
    }

    fn output(stdout: &str, stderr: &str) -> ShellOutput {
        ShellOutput {
            code: Some(0),
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
        }
    }

    fn silent() -> ShellOutput {
        output("", "")
    }

    fn store(home: &DevHome, shell: &Arc<FakeShell>) -> KeychainFileStore {
        let uid = unsafe { libc::getuid() };
        KeychainFileStore::new(home.clone(), Box::new(Arc::clone(shell)), uid)
    }

    fn key(reference: &str) -> FallbackKey {
        fallback_key(&SecretRef::new("K", "op", reference).unwrap())
    }

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A store as a past save left it: dir 0700, password and keychain 0600.
    fn seed(home: &DevHome) {
        std::fs::create_dir_all(home.secrets_dir()).unwrap();
        set_mode(&home.secrets_dir(), 0o700);
        write_private_file(&home.secret_fallback_password(), PASSWORD.as_bytes()).unwrap();
        write_private_file(&home.secret_fallback_keychain(), b"keychain").unwrap();
    }

    /// Shaped like the output captured from `/usr/bin/security -i` on macOS
    /// 27.0 on 2026-12-07: attributes on stdout, the password on stderr.
    fn found_block(account: &str, comment: &str) -> String {
        format!(
            "keychain: \"/scratch/fallback.keychain-db\"\nversion: 256\nclass: \"genp\"\n\
             attributes:\n    \"acct\"<blob>=\"{account}\"\n    \"icmt\"<blob>=\"{comment}\"\n    \
             \"svce\"<blob>=\"dev-secret-fallback\"\n"
        )
    }

    const HEX_PASSWORD_LINE: &str = "password: 0x6C696E65310A6C696E6532  \"line1\\012line2\"\n";
    const MISSING_LINE: &str = "find-generic-password: returned -25300\n";

    #[tokio::test]
    async fn save_creates_dir_password_and_keychain_script() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        let shell = FakeShell::creating(home.secret_fallback_keychain());
        let entries = [
            (key("a/b/c"), SecretValue::new("one")),
            (key("d/e/f"), SecretValue::new("two")),
        ];

        let outcome = store(&home, &shell).save(&entries, 1_700_000_000).await;

        outcome.unwrap();
        assert_eq!(mode(&home.secrets_dir()), 0o700);
        assert_eq!(mode(&home.secret_fallback_password()), 0o600);
        let password = std::fs::read_to_string(home.secret_fallback_password()).unwrap();
        assert_eq!(password.len(), 64);
        assert!(password.bytes().all(|b| b.is_ascii_hexdigit()));
        let scripts = shell.scripts();
        assert_eq!(scripts.len(), 1);
        let lines: Vec<&str> = scripts[0].lines().collect();
        let kc = format!("\"{}\"", home.secret_fallback_keychain().display());
        assert_eq!(lines[0], format!("create-keychain -p {password} {kc}"));
        assert_eq!(lines[1], format!("set-keychain-settings {kc}"));
        assert_eq!(lines.len(), 4);
        for (line, (key, value)) in lines[2..].iter().zip(&entries) {
            let expected = format!(
                "add-generic-password -U -a {} -s dev-secret-fallback -j saved-at=1700000000 -X {} {kc}",
                key.as_str(),
                hex::encode(value.expose())
            );
            assert_eq!(*line, expected);
        }
    }

    #[tokio::test]
    async fn save_never_writes_a_raw_value_or_forbidden_flag() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        let shell = FakeShell::creating(home.secret_fallback_keychain());
        let value = "p@ss word\n\"x";

        store(&home, &shell)
            .save(&[(key("a/b/c"), SecretValue::new(value))], 1)
            .await
            .unwrap();

        let script = shell.scripts().remove(0);
        assert!(!script.contains(value));
        assert!(script.contains(&hex::encode(value)));
        for token in script.split_whitespace() {
            assert!(
                !["-T", "-A", "-t", "-l", "-w"].contains(&token),
                "forbidden flag {token}"
            );
        }
    }

    #[tokio::test]
    async fn save_on_existing_keychain_unlocks_instead_of_creating() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let shell = FakeShell::new(vec![Ok(silent())]);

        store(&home, &shell)
            .save(&[(key("a/b/c"), SecretValue::new("v"))], 1)
            .await
            .unwrap();

        let script = shell.scripts().remove(0);
        assert!(script.starts_with(&format!("unlock-keychain -p {PASSWORD} ")));
        assert!(!script.contains("create-keychain"));
        let kept = std::fs::read_to_string(home.secret_fallback_password()).unwrap();
        assert_eq!(kept, PASSWORD);
    }

    #[tokio::test]
    async fn save_reports_a_noisy_run_and_a_keychain_that_was_not_made() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        let entries = [(key("a/b/c"), SecretValue::new("v"))];

        let silent_but_nothing_made = FakeShell::new(vec![Ok(silent())]);
        let error = store(&home, &silent_but_nothing_made)
            .save(&entries, 1)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            FallbackError::Security { action: "save", .. }
        ));

        seed(&home);
        let noisy = FakeShell::new(vec![Ok(output("", "add-generic-password: returned -1\n"))]);
        let error = store(&home, &noisy).save(&entries, 1).await.unwrap_err();
        assert!(matches!(
            error,
            FallbackError::Security { action: "save", .. }
        ));
    }

    #[tokio::test]
    async fn save_supersedes_a_value_too_long_for_a_line() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        let shell = FakeShell::creating(home.secret_fallback_keychain());
        let long = "x".repeat(MAX_LINE_BYTES);
        let entries = [
            (key("long"), SecretValue::new(long.as_str())),
            (key("short"), SecretValue::new("ok")),
        ];

        let outcome = store(&home, &shell).save(&entries, 1).await.unwrap();

        assert_eq!(outcome.too_long, [key("long")]);
        let script = shell.scripts().remove(0);
        let kc = format!("\"{}\"", home.secret_fallback_keychain().display());
        let superseded = format!(
            "add-generic-password -U -a {} -s dev-secret-fallback -j superseded -w \"\" {kc}",
            key("long").as_str()
        );
        assert!(script.lines().any(|line| line == superseded), "{script}");
        assert_eq!(script.matches("add-generic-password").count(), 2);
        assert!(script.contains(key("short").as_str()));
        assert!(!script.contains(&hex::encode(&long)));
        assert!(script.lines().all(|line| line.len() <= MAX_LINE_BYTES));
    }

    #[tokio::test]
    async fn save_overwrites_with_an_empty_value() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let shell = FakeShell::new(vec![Ok(silent())]);
        let entries = [
            (key("empty"), SecretValue::new("")),
            (key("full"), SecretValue::new("v")),
        ];

        store(&home, &shell).save(&entries, 7).await.unwrap();

        let script = shell.scripts().remove(0);
        let kc = format!("\"{}\"", home.secret_fallback_keychain().display());
        let empty_line = format!(
            "add-generic-password -U -a {} -s dev-secret-fallback -j saved-at=7 -w \"\" {kc}",
            key("empty").as_str()
        );
        assert!(script.lines().any(|line| line == empty_line), "{script}");
        assert_eq!(script.matches("add-generic-password").count(), 2);
        assert!(!script.contains("-X  "), "{script}");
    }

    #[tokio::test]
    async fn load_reads_a_saved_empty_value() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let asked = key("a/b/c");
        let stdout = found_block(asked.as_str(), "saved-at=5");
        let shell = FakeShell::new(vec![Ok(output(&stdout, "password: \n"))]);

        let loaded = store(&home, &shell)
            .load(std::slice::from_ref(&asked))
            .await
            .unwrap();

        assert_eq!(loaded.found[&asked].value.expose(), "");
        assert_eq!(loaded.found[&asked].saved_at, 5);
        assert!(loaded.notes.is_empty(), "{:?}", loaded.notes);
    }

    #[tokio::test]
    async fn a_marker_only_save_runs_nothing_when_no_keychain_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        let shell = FakeShell::new(vec![]);
        let long = "x".repeat(MAX_LINE_BYTES);
        let entries = [(key("long"), SecretValue::new(long.as_str()))];

        let outcome = store(&home, &shell).save(&entries, 1).await.unwrap();

        assert_eq!(outcome.too_long, [key("long")]);
        assert!(shell.scripts().is_empty());
        assert!(!home.secrets_dir().exists());
    }

    #[tokio::test]
    async fn a_marker_only_save_still_clears_an_existing_keychain() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let shell = FakeShell::new(vec![Ok(silent())]);
        let long = "x".repeat(MAX_LINE_BYTES);
        let entries = [(key("long"), SecretValue::new(long.as_str()))];

        let outcome = store(&home, &shell).save(&entries, 1).await.unwrap();

        assert_eq!(outcome.too_long, [key("long")]);
        let script = shell.scripts().remove(0);
        assert!(script.contains("-j superseded -w \"\""), "{script}");
    }

    #[tokio::test]
    async fn a_marker_only_save_still_refuses_a_symlinked_store_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path().join("dev"));
        std::fs::create_dir_all(tmp.path().join("dev")).unwrap();
        symlink(outside.path(), home.secrets_dir()).unwrap();
        let shell = FakeShell::new(vec![]);
        let long = "x".repeat(MAX_LINE_BYTES);
        let entries = [(key("long"), SecretValue::new(long.as_str()))];

        let error = store(&home, &shell).save(&entries, 1).await.unwrap_err();

        assert!(
            matches!(error, FallbackError::Unavailable { ref reason, .. } if reason == "it is a symlink"),
            "{error:?}"
        );
        assert!(shell.scripts().is_empty());
    }

    /// Remembers what `add-generic-password` stored and answers
    /// `find-generic-password` from it, so a save and a later load meet.
    struct RememberingShell {
        keychain: PathBuf,
        /// Account to (comment, upper-case hex value).
        items: Mutex<BTreeMap<String, (String, String)>>,
    }

    impl RememberingShell {
        fn answer(&self, script: &str) -> ShellOutput {
            let mut items = self.items.lock().unwrap();
            let (mut stdout, mut stderr) = (String::new(), String::new());
            for line in script.lines() {
                let words: Vec<&str> = line.split_whitespace().collect();
                match words[0] {
                    "create-keychain" => std::fs::write(&self.keychain, b"keychain").unwrap(),
                    "add-generic-password" => {
                        let hex = if words[8] == "-X" { words[9] } else { "" };
                        let item = (words[7].to_string(), hex.to_uppercase());
                        items.insert(words[3].to_string(), item);
                    }
                    "find-generic-password" => match items.get(words[2]) {
                        Some((comment, hex)) if hex.is_empty() => {
                            stdout.push_str(&found_block(words[2], comment));
                            stderr.push_str("password: \n");
                        }
                        Some((comment, hex)) => {
                            stdout.push_str(&found_block(words[2], comment));
                            stderr.push_str(&format!("password: 0x{hex}  \"\"\n"));
                        }
                        None => stderr.push_str(MISSING_LINE),
                    },
                    _ => {}
                }
            }
            output(&stdout, &stderr)
        }
    }

    impl SecurityShell for Arc<RememberingShell> {
        fn run<'a>(&'a self, script: &'a SecretValue) -> FallbackFut<'a, ShellOutput> {
            let answer = self.answer(script.expose());
            Box::pin(async move { Ok(answer) })
        }
    }

    fn op_registry(
        provider: FakeProvider,
        home: &DevHome,
        shell: &Arc<RememberingShell>,
    ) -> ProviderRegistry {
        let mut registry = ProviderRegistry::empty(Path::new("/workspace"), PluginPath::default());
        registry.register(Box::new(provider.named("op").supporting_fallback()));
        let uid = unsafe { libc::getuid() };
        let store = KeychainFileStore::new(home.clone(), Box::new(Arc::clone(shell)), uid);
        registry.with_fallback(Box::new(store))
    }

    #[tokio::test]
    async fn an_outage_after_a_value_too_long_to_save_fails_instead_of_serving_the_older_copy() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        let shell = Arc::new(RememberingShell {
            keychain: home.secret_fallback_keychain(),
            items: Mutex::new(BTreeMap::new()),
        });
        let wanted = [SecretRef::new("A", "op", "a/b/c").unwrap()];
        let registry = |provider: FakeProvider| op_registry(provider, &home, &shell);
        let down = || FakeProvider::unavailable("op is down");
        let answering = |value: &str| FakeProvider::answering(&[("A", value)]);

        registry(answering("old-sentinel"))
            .resolve_all(&wanted)
            .await
            .unwrap();
        let served = registry(down()).resolve_all(&wanted).await.unwrap();
        assert_eq!(served.values[0].1.expose(), "old-sentinel");

        let long = "x".repeat(MAX_LINE_BYTES);
        registry(answering(&long))
            .resolve_all(&wanted)
            .await
            .unwrap();
        let error = registry(down()).resolve_all(&wanted).await.unwrap_err();

        let shown = format!("{error}");
        assert!(shown.contains("op is down"), "{shown}");
        assert!(!shown.contains("old-sentinel"), "{shown}");
    }

    #[tokio::test]
    async fn load_reads_a_superseded_item_as_absent_without_a_note() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let (cleared, kept) = (key("a/b/c"), key("d/e/f"));
        let stdout = format!(
            "{}{}",
            found_block(cleared.as_str(), "superseded"),
            found_block(kept.as_str(), "saved-at=5")
        );
        let stderr = format!("password: \n{HEX_PASSWORD_LINE}");
        let shell = FakeShell::new(vec![Ok(output(&stdout, &stderr))]);

        let loaded = store(&home, &shell)
            .load(&[cleared.clone(), kept.clone()])
            .await
            .unwrap();

        assert!(!loaded.found.contains_key(&cleared));
        assert_eq!(loaded.found[&kept].value.expose(), "line1\nline2");
        assert!(loaded.notes.is_empty(), "{:?}", loaded.notes);
    }

    #[tokio::test]
    async fn a_keychain_created_by_a_failed_save_is_still_made_0600() {
        let failures = [
            Ok(output("", "add-generic-password: returned -1\n")),
            Err(FallbackError::TimedOut),
        ];
        for failure in failures {
            let tmp = tempfile::tempdir().unwrap();
            let home = DevHome::at(tmp.path());
            let shell = FakeShell::creating(home.secret_fallback_keychain());
            *shell.answers.lock().unwrap() = vec![failure].into();

            let error = store(&home, &shell)
                .save(&[(key("a/b/c"), SecretValue::new("v"))], 1)
                .await
                .unwrap_err();

            assert!(matches!(
                error,
                FallbackError::Security { action: "save", .. } | FallbackError::TimedOut
            ));
            assert_eq!(mode(&home.secret_fallback_keychain()), 0o600);
        }
    }

    #[tokio::test]
    async fn a_keychain_dev_just_created_is_made_0600_without_a_note() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        let shell = FakeShell::creating(home.secret_fallback_keychain());

        let outcome = store(&home, &shell)
            .save(&[(key("a/b/c"), SecretValue::new("v"))], 1)
            .await
            .unwrap();

        assert_eq!(mode(&home.secret_fallback_keychain()), 0o600);
        assert!(outcome.notes.is_empty(), "{:?}", outcome.notes);
    }

    #[tokio::test]
    async fn a_keychain_loosened_later_is_repaired_with_a_note_on_save() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        set_mode(&home.secret_fallback_keychain(), 0o644);
        let shell = FakeShell::new(vec![Ok(silent())]);

        let outcome = store(&home, &shell)
            .save(&[(key("a/b/c"), SecretValue::new("v"))], 1)
            .await
            .unwrap();

        assert_eq!(mode(&home.secret_fallback_keychain()), 0o600);
        let shown = home.secret_fallback_keychain().display().to_string();
        assert!(
            outcome.notes.iter().any(|note| note.contains(&shown)),
            "{:?}",
            outcome.notes
        );
    }

    #[tokio::test]
    async fn empty_batches_touch_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        let shell = FakeShell::new(vec![]);
        let store = store(&home, &shell);

        store.save(&[], 1).await.unwrap();
        store.load(&[]).await.unwrap();

        assert!(shell.scripts().is_empty());
        assert!(!home.secrets_dir().exists());
    }

    #[tokio::test]
    async fn load_with_nothing_saved_is_empty_without_running_security() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        let shell = FakeShell::new(vec![]);

        let loaded = store(&home, &shell).load(&[key("a/b/c")]).await.unwrap();

        assert!(loaded.found.is_empty());
        assert!(shell.scripts().is_empty());
        assert!(!home.secrets_dir().exists());
    }

    #[tokio::test]
    async fn load_sends_one_unlock_and_one_find_per_key() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let shell = FakeShell::new(vec![Ok(output("", MISSING_LINE))]);
        let keys = [key("a/b/c"), key("d/e/f")];

        store(&home, &shell).load(&keys).await.unwrap();

        let scripts = shell.scripts();
        assert_eq!(scripts.len(), 1);
        let lines: Vec<&str> = scripts[0].lines().collect();
        assert!(lines[0].starts_with(&format!("unlock-keychain -p {PASSWORD} ")));
        assert_eq!(lines.len(), 3);
        for (line, key) in lines[1..].iter().zip(&keys) {
            assert!(line.starts_with(&format!(
                "find-generic-password -a {} -s dev-secret-fallback -g ",
                key.as_str()
            )));
        }
    }

    #[tokio::test]
    async fn load_parses_found_and_absent_items() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let (present, absent) = (key("a/b/c"), key("d/e/f"));
        let stdout = found_block(present.as_str(), "saved-at=1700000000");
        let shell = FakeShell::new(vec![Ok(output(
            &stdout,
            &format!("{HEX_PASSWORD_LINE}{MISSING_LINE}"),
        ))]);

        let loaded = store(&home, &shell)
            .load(&[present.clone(), absent.clone()])
            .await
            .unwrap();

        assert_eq!(loaded.found.len(), 1);
        assert_eq!(loaded.found[&present].value.expose(), "line1\nline2");
        assert_eq!(loaded.found[&present].saved_at, 1_700_000_000);
        assert!(!loaded.found.contains_key(&absent));
        assert!(loaded.notes.is_empty());
    }

    #[tokio::test]
    async fn load_leaves_out_an_item_it_cannot_read_and_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let asked = key("a/b/c");
        let cases = [
            (
                found_block(asked.as_str(), "saved-at=soon"),
                HEX_PASSWORD_LINE,
            ),
            (
                found_block(asked.as_str(), "saved-at=1"),
                "password: 0xZZ\n",
            ),
        ];
        for (stdout, stderr) in cases {
            let shell = FakeShell::new(vec![Ok(output(&stdout, stderr))]);

            let loaded = store(&home, &shell)
                .load(std::slice::from_ref(&asked))
                .await
                .unwrap();

            assert!(loaded.found.is_empty());
            assert_eq!(loaded.notes.len(), 1);
        }
    }

    #[tokio::test]
    async fn load_mismatched_output_is_an_error_not_a_panic() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let asked = key("a/b/c");
        let block = found_block(asked.as_str(), "saved-at=1");
        let cases = [
            (block.clone(), String::new()),
            (
                block.clone(),
                format!("{HEX_PASSWORD_LINE}{HEX_PASSWORD_LINE}"),
            ),
            (
                "keychain: junk\n".to_string(),
                "password: junk\n".to_string(),
            ),
            ("keychain: junk\n".to_string(), "garbage\n".to_string()),
        ];
        for (stdout, stderr) in cases {
            let shell = FakeShell::new(vec![Ok(output(&stdout, &stderr))]);

            let error = store(&home, &shell)
                .load(std::slice::from_ref(&asked))
                .await
                .unwrap_err();

            assert!(matches!(
                error,
                FallbackError::Security { action: "load", .. }
            ));
        }
    }

    #[tokio::test]
    async fn load_with_wrong_password_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let wrong = "unlock-keychain: returned -25293\n";
        let locked = "find-generic-password: returned -60008\n";
        for stderr in [wrong, locked] {
            let shell = FakeShell::new(vec![Ok(output("", stderr))]);

            let error = store(&home, &shell)
                .load(&[key("a/b/c")])
                .await
                .unwrap_err();

            assert!(matches!(
                error,
                FallbackError::Security { action: "load", .. }
            ));
        }
    }

    #[tokio::test]
    async fn load_ignores_a_block_for_an_unasked_account() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let stdout = found_block(key("someone/else").as_str(), "saved-at=1");
        let shell = FakeShell::new(vec![Ok(output(&stdout, HEX_PASSWORD_LINE))]);

        let error = store(&home, &shell)
            .load(&[key("a/b/c")])
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            FallbackError::Security { action: "load", .. }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn security_call_times_out_at_the_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let store = KeychainFileStore::new(home, Box::new(HangingShell), unsafe { libc::getuid() });
        let started = Instant::now();

        let ended = tokio::time::timeout(SECURITY_BUDGET * 3, store.load(&[key("a/b/c")]))
            .await
            .expect("the store's own bound did not fire");

        assert!(matches!(ended, Err(FallbackError::TimedOut)));
        assert_eq!(started.elapsed(), SECURITY_BUDGET);
    }

    #[tokio::test(start_paused = true)]
    async fn save_gives_up_on_a_held_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let _held = lock_file(&home.secret_fallback_lock(), LockWait::NonBlocking)
            .unwrap()
            .expect("the test takes the lock first");
        let shell = FakeShell::new(vec![]);
        let started = Instant::now();

        let ended = tokio::time::timeout(
            LOCK_WAIT * 3,
            store(&home, &shell).save(&[(key("a/b/c"), SecretValue::new("v"))], 1),
        )
        .await
        .expect("the lock wait did not give up");

        assert!(matches!(ended, Err(FallbackError::LockTimeout { .. })));
        let waited = started.elapsed();
        assert!(waited >= LOCK_WAIT, "{waited:?}");
        assert!(waited < LOCK_WAIT + Duration::from_secs(1), "{waited:?}");
        assert!(shell.scripts().is_empty());
    }

    #[tokio::test]
    async fn loose_modes_are_repaired_with_a_note() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        set_mode(&home.secret_fallback_password(), 0o644);
        set_mode(&home.secret_fallback_keychain(), 0o640);
        set_mode(&home.secrets_dir(), 0o755);
        let shell = FakeShell::new(vec![Ok(output("", MISSING_LINE))]);

        let loaded = store(&home, &shell).load(&[key("a/b/c")]).await.unwrap();

        assert_eq!(mode(&home.secrets_dir()), 0o700);
        assert_eq!(mode(&home.secret_fallback_password()), 0o600);
        assert_eq!(mode(&home.secret_fallback_keychain()), 0o600);
        for path in [
            home.secrets_dir(),
            home.secret_fallback_password(),
            home.secret_fallback_keychain(),
        ] {
            let shown = path.display().to_string();
            assert!(
                loaded.notes.iter().any(|note| note.contains(&shown)),
                "no note for {shown}: {:?}",
                loaded.notes
            );
        }
    }

    #[tokio::test]
    async fn a_symlinked_path_is_refused() {
        for which in 0..3 {
            let tmp = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let home = DevHome::at(tmp.path().join("dev"));
            std::fs::create_dir_all(tmp.path().join("dev")).unwrap();
            if which == 0 {
                set_mode(outside.path(), 0o755);
                symlink(outside.path(), home.secrets_dir()).unwrap();
            } else {
                seed(&home);
                let target = outside.path().join("target");
                std::fs::write(&target, PASSWORD).unwrap();
                let link = if which == 1 {
                    home.secret_fallback_password()
                } else {
                    home.secret_fallback_keychain()
                };
                std::fs::remove_file(&link).unwrap();
                symlink(&target, &link).unwrap();
            }
            let shell = FakeShell::new(vec![]);

            let error = store(&home, &shell)
                .load(&[key("a/b/c")])
                .await
                .unwrap_err();

            assert!(
                matches!(error, FallbackError::Unavailable { .. }),
                "case {which}"
            );
            assert!(shell.scripts().is_empty());
            assert_eq!(mode(outside.path()), 0o755, "the target was not chmodded");
        }
    }

    #[tokio::test]
    async fn a_wrong_type_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        std::fs::remove_file(home.secret_fallback_keychain()).unwrap();
        std::fs::create_dir(home.secret_fallback_keychain()).unwrap();
        let shell = FakeShell::new(vec![]);

        let error = store(&home, &shell)
            .load(&[key("a/b/c")])
            .await
            .unwrap_err();

        assert!(matches!(error, FallbackError::Unavailable { .. }));
        assert!(shell.scripts().is_empty());
    }

    #[tokio::test]
    async fn a_foreign_owner_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        let shell = FakeShell::new(vec![]);
        let uid = unsafe { libc::getuid() } + 1;
        let store = KeychainFileStore::new(home, Box::new(Arc::clone(&shell)), uid);

        let error = store.load(&[key("a/b/c")]).await.unwrap_err();

        assert!(matches!(error, FallbackError::Unavailable { .. }));
        assert!(shell.scripts().is_empty());
    }

    #[tokio::test]
    async fn a_keychain_without_its_password_is_refused_and_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        std::fs::remove_file(home.secret_fallback_password()).unwrap();
        let shell = FakeShell::new(vec![]);
        let entries = [(key("a/b/c"), SecretValue::new("v"))];

        let on_load = store(&home, &shell)
            .load(&[key("a/b/c")])
            .await
            .unwrap_err();
        let on_save = store(&home, &shell).save(&entries, 1).await.unwrap_err();

        for error in [on_load, on_save] {
            assert!(matches!(error, FallbackError::Unavailable { .. }));
            assert!(error.to_string().contains("remove"), "{error}");
        }
        assert!(home.secret_fallback_keychain().exists());
        assert!(shell.scripts().is_empty());
    }

    #[tokio::test]
    async fn a_malformed_password_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        seed(&home);
        write_private_file(&home.secret_fallback_password(), b"not-hex").unwrap();
        let shell = FakeShell::new(vec![]);

        let error = store(&home, &shell)
            .load(&[key("a/b/c")])
            .await
            .unwrap_err();

        assert!(matches!(error, FallbackError::Unavailable { .. }));
        assert!(!error.to_string().contains("not-hex"));
    }

    #[tokio::test]
    async fn a_quote_in_the_path_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path().join("a\"b"));
        let shell = FakeShell::new(vec![]);
        let store = store(&home, &shell);

        let on_save = store
            .save(&[(key("a/b/c"), SecretValue::new("v"))], 1)
            .await
            .unwrap_err();
        let on_load = store.load(&[key("a/b/c")]).await.unwrap_err();

        assert!(matches!(on_save, FallbackError::Unavailable { .. }));
        assert!(matches!(on_load, FallbackError::Unavailable { .. }));
        assert!(shell.scripts().is_empty());
    }

    /// A failed save whose `security` run echoed `noisy` on both streams.
    async fn noisy_save_error(home: &DevHome, value: &str, noisy: &str) -> FallbackError {
        let shell = FakeShell::creating(home.secret_fallback_keychain());
        let noise = Ok(ShellOutput {
            code: Some(1),
            stdout: noisy.to_string(),
            stderr: noisy.to_string(),
        });
        shell.answers.lock().unwrap().push_front(noise);
        store(home, &shell)
            .save(&[(key("a/b/c"), SecretValue::new(value))], 1)
            .await
            .unwrap_err()
    }

    /// Every way a load fails on output that echoes `noisy`.
    async fn noisy_load_errors(home: &DevHome, noisy: &str) -> Vec<FallbackError> {
        let answers = [
            (
                noisy.to_string(),
                format!("unlock-keychain: returned -25293 {noisy}"),
            ),
            (
                noisy.to_string(),
                format!("find-generic-password: returned -60008 {noisy}"),
            ),
            (format!("keychain: {noisy}"), noisy.to_string()),
        ];
        let mut errors = Vec::new();
        for (stdout, stderr) in answers {
            let shell = FakeShell::new(vec![Ok(output(&stdout, &stderr))]);
            errors.push(store(home, &shell).load(&[key("a/b/c")]).await.unwrap_err());
        }
        errors
    }

    #[tokio::test]
    async fn no_error_text_leaks() {
        let tmp = tempfile::tempdir().unwrap();
        let home = DevHome::at(tmp.path());
        let value = "the-secret-value";
        let noisy = format!("{MARKER} {value} {PASSWORD}\n");

        let mut errors = vec![noisy_save_error(&home, value, &noisy).await];
        errors.extend(noisy_load_errors(&home, &noisy).await);
        errors.push(FallbackError::TimedOut);
        errors.push(FallbackError::LockTimeout {
            path: home.secret_fallback_lock(),
        });

        assert_eq!(errors.len(), 6);
        let password = std::fs::read_to_string(home.secret_fallback_password()).unwrap();
        for error in errors {
            let shown = error.to_string();
            for secret in [value, PASSWORD, MARKER, password.as_str()] {
                assert!(!shown.contains(secret), "{shown}");
            }
        }
    }
}
