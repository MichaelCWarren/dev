//! The ownership and mode every path of the store must have, checked before
//! each use.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use super::FallbackError;
use crate::util::paths::DevHome;

#[derive(Clone, Copy)]
enum Kind {
    Dir,
    File,
}

impl Kind {
    fn matches(self, file_type: std::fs::FileType) -> bool {
        match self {
            Kind::Dir => file_type.is_dir(),
            Kind::File => file_type.is_file(),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Dir => "a directory",
            Kind::File => "a regular file",
        }
    }
}

/// Creates `secrets_dir()` at 0700 when it is missing. Whatever already sits
/// there is left to [`check_all`], because `chmod` follows a symlink.
pub(super) fn ensure_secrets_dir(home: &DevHome) -> Result<(), FallbackError> {
    let dir = home.secrets_dir();
    match std::fs::symlink_metadata(&dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let created = std::fs::create_dir_all(&dir).and_then(|()| {
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            });
            created.map_err(|source| FallbackError::Io { path: dir, source })
        }
        Err(source) => Err(FallbackError::Io { path: dir, source }),
        Ok(_) => Ok(()),
    }
}

/// Checks every path the store owns that exists. Looser modes are repaired
/// and noted; anything else wrong is refused.
pub(super) fn check_all(
    home: &DevHome,
    uid: u32,
    notes: &mut Vec<String>,
) -> Result<(), FallbackError> {
    check(&home.secrets_dir(), Kind::Dir, 0o700, uid, notes)?;
    check(
        &home.secret_fallback_password(),
        Kind::File,
        0o600,
        uid,
        notes,
    )?;
    check(
        &home.secret_fallback_keychain(),
        Kind::File,
        0o600,
        uid,
        notes,
    )
}

fn check(
    path: &Path,
    kind: Kind,
    mode: u32,
    uid: u32,
    notes: &mut Vec<String>,
) -> Result<(), FallbackError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(FallbackError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let file_type = metadata.file_type();
    let refusal = if file_type.is_symlink() {
        Some("it is a symlink".to_string())
    } else if !kind.matches(file_type) {
        Some(format!("it is not {}", kind.name()))
    } else if metadata.uid() != uid {
        Some("it is owned by another user".to_string())
    } else {
        None
    };
    if let Some(reason) = refusal {
        return Err(FallbackError::Unavailable {
            path: path.to_path_buf(),
            reason,
        });
    }
    repair_mode(path, metadata.mode() & 0o7777, mode, notes)
}

fn repair_mode(
    path: &Path,
    current: u32,
    expected: u32,
    notes: &mut Vec<String>,
) -> Result<(), FallbackError> {
    if current & !expected == 0 {
        return Ok(());
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(expected)).map_err(
        |source| FallbackError::Io {
            path: path.to_path_buf(),
            source,
        },
    )?;
    notes.push(format!(
        "Tightened the permissions on {} from {current:o} to {expected:o}.",
        path.display()
    ));
    Ok(())
}
