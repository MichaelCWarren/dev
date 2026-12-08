use std::io;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::error::DevError;
use crate::runtime::stop::UnrecordedRun;

/// The caller's own byte streams for a non-TTY exec: what feeds the process's
/// stdin, and where its stdout and stderr go.
pub struct PipedStdio {
    /// `None` attaches no stdin at all, so the process reads EOF at once and
    /// nothing has to pump an empty stream into it.
    pub stdin: Option<Box<dyn AsyncRead + Send + Unpin>>,
    pub stdout: Box<dyn AsyncWrite + Send + Unpin>,
    pub stderr: Box<dyn AsyncWrite + Send + Unpin>,
    /// `Some` only for a run that recorded no session. How a runtime uses it
    /// is in [`crate::runtime::stop`].
    #[cfg_attr(not(all(target_os = "macos", feature = "apple")), allow(dead_code))]
    pub unrecorded: Option<UnrecordedRun>,
}

impl PipedStdio {
    /// This process's own stdin, stdout and stderr.
    pub fn process() -> Self {
        Self {
            stdin: Some(Box::new(tokio::io::stdin())),
            stdout: Box::new(tokio::io::stdout()),
            stderr: Box::new(tokio::io::stderr()),
            unrecorded: None,
        }
    }
}

/// Copy `reader` into `writer` until the reader's EOF, then half-close the
/// writer so the process on the other end sees its own EOF.
pub(crate) async fn forward_stdin<R, W>(mut reader: R, mut writer: W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    tokio::io::copy(&mut reader, &mut writer).await?;
    writer.shutdown().await
}

/// Write a command's output to this process's stdout at once, rather than
/// when a buffer fills.
///
/// The one place a write to the host's stdout is told apart from every other
/// write: a reader that went away is [`DevError::HostOutputClosed`], which
/// `dev exec` ends on as SIGPIPE would end a local command. Any other failure
/// is `dev`'s own.
pub(crate) async fn write_host_stdout<W>(stdout: &mut W, bytes: &[u8]) -> Result<(), DevError>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let written = match stdout.write_all(bytes).await {
        Ok(()) => stdout.flush().await,
        Err(e) => Err(e),
    };
    written.map_err(|e| match e.kind() {
        io::ErrorKind::BrokenPipe => DevError::HostOutputClosed(e),
        _ => DevError::Io(e),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::fake_daemon::FailingWrites;

    /// A full disk behind `dev exec > file` is `dev` failing, which a local
    /// command reports too, not its reader going away.
    #[tokio::test]
    async fn only_a_reader_that_went_away_closes_the_host_output() {
        let closed = write_host_stdout(&mut FailingWrites(io::ErrorKind::BrokenPipe), b"y").await;
        let full = write_host_stdout(&mut FailingWrites(io::ErrorKind::StorageFull), b"y").await;

        assert!(
            matches!(closed, Err(DevError::HostOutputClosed(_))),
            "{closed:?}"
        );
        assert!(
            matches!(&full, Err(DevError::Io(e)) if e.kind() == io::ErrorKind::StorageFull),
            "{full:?}"
        );
    }
}
