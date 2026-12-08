//! How `dev exec` and a runtime agree on ending a run that recorded no session
//! (the image has no `/bin/sh`). A recorded run hangs its own session up, so
//! its traps run. An unrecorded one has nothing in the container to do that,
//! so the runtime is the only thing that can stop its process. The rules a
//! runtime follows are on [`UnrecordedRun`].

use tokio::sync::watch;

use crate::error::DevError;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// The runtime's half of a stop contract, handed over only for a run that
/// recorded no session. A runtime holding it follows these rules:
///
/// - Hold it from the start until the run's future resolves, drain included.
///   A start that fails is no stop: its cleanup kill may be refused silently,
///   but a timeout or any other failure of that kill is reported.
/// - Until the exit is seen, stop on a request for N, or on an abnormal ending
///   with [`stop_signal_for`]: the signal, a grace, SIGKILL, each call bounded
///   and the whole stop within `session::RELEASE_BUDGET`. Every stop passes
///   the exit wait if it is unspent, so a kill that works is confirmed.
/// - Call [`Self::confirm_stopped`] when, and only when, the exit is seen. An
///   accepted SIGKILL is not a seen exit. `dev exec` reads nothing else from
///   the run but whether it never started.
/// - A request after the seen exit gives the drain one grace more, then ends it.
/// - Warn about a refused or timed-out signal to a started process unless the
///   exit is then seen.
/// - A runtime that cannot stop a process drops this at once and never confirms.
pub struct UnrecordedRun {
    requests: watch::Receiver<Option<i32>>,
    confirmed: Arc<AtomicBool>,
}

impl UnrecordedRun {
    /// Resolves with the signal `dev exec` asked for. A request made before
    /// this is first polled is still seen. Never resolves if no request is
    /// made, including when `dev exec`'s half is gone. Safe to drop mid-wait
    /// and call again.
    #[cfg_attr(not(all(target_os = "macos", feature = "apple")), allow(dead_code))]
    pub async fn stop_requested(&mut self) -> i32 {
        let seen = self
            .requests
            .wait_for(|request| request.is_some())
            .await
            .map(|request| request.unwrap_or_default());
        match seen {
            Ok(signal) => signal,
            Err(_) => std::future::pending().await,
        }
    }

    /// Record that the process was seen to exit, by a stop or on its own.
    #[cfg_attr(not(all(target_os = "macos", feature = "apple")), allow(dead_code))]
    pub fn confirm_stopped(&self) {
        self.confirmed.store(true, Ordering::SeqCst);
    }
}

/// `dev exec`'s half of the stop contract.
pub(crate) struct StopControl {
    requests: watch::Sender<Option<i32>>,
    confirmed: Arc<AtomicBool>,
}

impl StopControl {
    /// Ask the runtime to stop the run with `signal`. Returns whether the
    /// runtime still holds the run, and so may act on the request.
    pub(crate) fn request_stop(&self, signal: i32) -> bool {
        self.requests.send(Some(signal)).is_ok()
    }

    pub(crate) fn confirmed_stopped(&self) -> bool {
        self.confirmed.load(Ordering::SeqCst)
    }
}

pub(crate) fn unrecorded_run() -> (StopControl, UnrecordedRun) {
    let (requests, receiver) = watch::channel(None);
    let confirmed = Arc::new(AtomicBool::new(false));
    (
        StopControl {
            requests,
            confirmed: Arc::clone(&confirmed),
        },
        UnrecordedRun {
            requests: receiver,
            confirmed,
        },
    )
}

/// The signal a runtime sends when it stops a run itself on a failed ending.
#[cfg_attr(not(all(target_os = "macos", feature = "apple")), allow(dead_code))]
pub(crate) fn stop_signal_for(error: &DevError) -> i32 {
    match error {
        DevError::HostOutputClosed(_) => libc::SIGPIPE,
        _ => libc::SIGTERM,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::time::Duration;

    #[tokio::test]
    async fn a_stop_requested_before_the_runtime_listens_is_still_seen() {
        let (control, mut run) = unrecorded_run();
        control.request_stop(libc::SIGINT);

        let seen = tokio::time::timeout(Duration::from_secs(5), run.stop_requested()).await;

        assert_eq!(seen.ok(), Some(libc::SIGINT));
    }

    #[tokio::test(start_paused = true)]
    async fn no_stop_is_seen_until_one_is_asked_for() {
        let (control, mut run) = unrecorded_run();
        let alive = tokio::time::timeout(Duration::from_secs(1), run.stop_requested()).await;
        drop(control);
        let dropped = tokio::time::timeout(Duration::from_secs(1), run.stop_requested()).await;

        assert!(alive.is_err(), "{alive:?}");
        assert!(dropped.is_err(), "{dropped:?}");
    }

    #[test]
    fn a_request_says_whether_the_runtime_still_holds_the_run() {
        let (control, run) = unrecorded_run();
        assert!(control.request_stop(libc::SIGINT));
        drop(run);
        assert!(!control.request_stop(libc::SIGINT));
    }

    #[test]
    fn a_stop_is_confirmed_only_by_the_runtime() {
        let (control, run) = unrecorded_run();
        assert!(!control.confirmed_stopped());
        run.confirm_stopped();
        assert!(control.confirmed_stopped());

        let (control, run) = unrecorded_run();
        drop(run);
        control.request_stop(libc::SIGTERM);
        assert!(!control.confirmed_stopped());
    }

    #[test]
    fn a_failed_ending_is_stopped_with_the_matching_signal() {
        let closed = DevError::HostOutputClosed(io::Error::from(io::ErrorKind::BrokenPipe));
        let io_failure = DevError::Io(io::Error::from(io::ErrorKind::StorageFull));
        let runtime = DevError::Runtime("boom".into());

        assert_eq!(stop_signal_for(&closed), libc::SIGPIPE);
        assert_eq!(stop_signal_for(&io_failure), libc::SIGTERM);
        assert_eq!(stop_signal_for(&runtime), libc::SIGTERM);
    }
}
