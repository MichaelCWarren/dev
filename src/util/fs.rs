use std::io::Write;
use std::path::Path;

/// Written whole or not at all, readable by the owner only. The temp file
/// sits beside the target so the rename never crosses a filesystem.
pub(crate) fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    std::fs::create_dir_all(dir)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let temp = dir.join(format!("{name}.{}.tmp", std::process::id()));
    let mut open = std::fs::OpenOptions::new();
    open.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let written = open
        .open(&temp)
        .and_then(|mut file| file.write_all(bytes))
        .and_then(|()| std::fs::rename(&temp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    written
}

/// A file that is already gone counts as removed.
pub(crate) fn remove_if_present(path: &Path) -> anyhow::Result<()> {
    use anyhow::Context;
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Whether [`lock_file`] waits for another holder or gives up at once.
pub(crate) enum LockWait {
    Block,
    NonBlocking,
}

/// Open `path` (created at 0600 when missing) and take an exclusive `flock`
/// on it, released when the file drops. `Ok(None)` only for
/// [`LockWait::NonBlocking`] when someone else holds the lock.
pub(crate) fn lock_file(path: &Path, wait: LockWait) -> anyhow::Result<Option<std::fs::File>> {
    use anyhow::Context;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let operation = match wait {
        LockWait::Block => libc::LOCK_EX,
        LockWait::NonBlocking => libc::LOCK_EX | libc::LOCK_NB,
    };
    if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
        return Ok(Some(file));
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::WouldBlock {
        return Ok(None);
    }
    Err(error).with_context(|| format!("locking {}", path.display()))
}

/// Writes a test fixture that may be exec'd, from a short-lived `sh` rather
/// than from the test process. A write descriptor open here is copied into any
/// child a parallel test forks, and until that child execs, Linux refuses to
/// exec the file (ETXTBSY). Every exec'd fixture goes through [`plant`] or
/// [`plant_script`] for that reason.
#[cfg(test)]
fn write_fixture(path: &Path, contents: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    let mut writer = Command::new("sh")
        .args(["-c", "cat > \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawning sh to write a fixture");
    let mut stdin = writer.stdin.take().expect("piped stdin");
    // An `sh` that could not open the file exits early and breaks the pipe;
    // its exit status is the better report, so it is checked first.
    let written = stdin.write_all(contents.as_bytes());
    drop(stdin);
    let status = writer.wait().unwrap();
    assert!(status.success(), "writing {}: sh {status}", path.display());
    written.unwrap_or_else(|error| panic!("writing {}: {error}", path.display()));
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// An empty `#!/bin/sh` script at `dir/name`, for tests that only need
/// something to find or spawn.
#[cfg(test)]
pub(crate) fn plant(dir: &Path, name: &str, mode: u32) -> std::path::PathBuf {
    let path = dir.join(name);
    write_fixture(&path, "#!/bin/sh\n", mode);
    path
}

/// An executable `#!/bin/sh` script at `dir/name` that runs `body`.
#[cfg(test)]
pub(crate) fn plant_script(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    write_fixture(&path, &format!("#!/bin/sh\n{body}\n"), 0o755);
    path
}
