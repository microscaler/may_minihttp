//! Connection coroutines that died of a stack overflow.
//!
//! When a coroutine runs off the end of its stack, `generator` abandons it: the frames are not
//! unwound and no destructor runs. For a connection coroutine that means the `TcpStream` it owns
//! is never dropped, so the socket stays open (the client waits for a response that cannot come)
//! and the descriptor and the `open_connections` level are never given back.
//!
//! The one trace such a coroutine leaves is its [`JoinHandle`]: it finishes with
//! `generator::Error::StackErr`. The accept loop hands every connection's handle to
//! [`watch`]; one thread looks at the handles ten times a second, and for a connection that
//! ended that way it closes the socket, gives the level back, logs an error and calls the hook
//! set with [`set_connection_overflow_hook`].
//!
//! The thread is an OS thread on purpose. A coroutine abandoned in the middle of a call may have
//! held a lock that is now never released, and coroutines that wait for it take `may`'s workers
//! with them; a watcher that was a coroutine could then never run.
//!
//! On macOS a process survives only its first overflow: a second one on the same worker thread ends
//! it with SIGILL, watched or not (see `tests/connection_stack_overflow.rs`).
//!
//! Cost for a healthy connection: one short lock when it is accepted, and its handle kept until
//! the next pass after it ends.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, Once, OnceLock, PoisonError};
use std::time::Duration;

use may::coroutine::JoinHandle;

/// How often the watcher looks at the connections: the longest a dead connection's socket stays
/// open, and the longest the hook waits.
const PASS_EVERY: Duration = Duration::from_millis(100);

/// A connection whose coroutine overflowed its stack, as given to the hook set with
/// [`set_connection_overflow_hook`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConnectionOverflow {
    /// The connection's socket (the descriptor on Unix, the `SOCKET` on Windows): the `id` given
    /// to [`HttpServiceFactory::new_service`](crate::HttpServiceFactory::new_service).
    pub socket: usize,
    /// The coroutine's stack in bytes.
    pub stack_bytes: usize,
    /// Whether the server closed the socket. Always `false` on Windows, where it is left open.
    pub socket_closed: bool,
}

struct Watched {
    handle: JoinHandle<()>,
    socket: usize,
}

static WATCHED: Mutex<Vec<Watched>> = Mutex::new(Vec::new());
static HOOK: OnceLock<fn(&ConnectionOverflow)> = OnceLock::new();
static OVERFLOWS: AtomicU64 = AtomicU64::new(0);

/// Sets the function the server calls when a connection's coroutine overflowed its stack, after
/// it has closed that connection's socket. Returns `false`, changing nothing, if one is already
/// set.
///
/// The hook runs on the watcher's own thread, not in a coroutine, within about a tenth of a second
/// of the overflow. The process is in an unknown state by then (see the module's notes on locks
/// that are never released), so a service that cannot tolerate that should log and exit here.
pub fn set_connection_overflow_hook(hook: fn(&ConnectionOverflow)) -> bool {
    HOOK.set(hook).is_ok()
}

/// How many connection coroutines have overflowed their stack since the process started.
pub fn connection_overflows() -> u64 {
    OVERFLOWS.load(Ordering::Relaxed)
}

/// Watches one connection's coroutine. `socket` is the stream's descriptor (`SOCKET` on Windows),
/// read before the stream moved into the coroutine.
pub(crate) fn watch(handle: JoinHandle<()>, socket: usize) {
    static START: Once = Once::new();
    START.call_once(|| {
        let spawned = std::thread::Builder::new()
            .name("minihttp-conn-watch".to_owned())
            .spawn(|| loop {
                std::thread::sleep(PASS_EVERY);
                pass();
            });
        if let Err(e) = spawned {
            error!("connection watcher not started, a connection whose coroutine overflows its stack will leak its socket: {e}");
        }
    });
    WATCHED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(Watched { handle, socket });
}

/// One look at every watched connection: the ended ones leave the list, and those that ended in a
/// stack overflow are cleaned up and reported.
fn pass() {
    let ended: Vec<Watched> = {
        let mut watched = WATCHED.lock().unwrap_or_else(PoisonError::into_inner);
        let mut ended = Vec::new();
        let mut i = 0;
        while i < watched.len() {
            // `is_finished` from may 0.3.53 on; `is_done` is what every 0.3 release has.
            #[allow(deprecated)]
            let done = watched[i].handle.is_done();
            if done {
                ended.push(watched.swap_remove(i));
            } else {
                i += 1;
            }
        }
        ended
    };
    for Watched { handle, socket } in ended {
        let stack_bytes = handle.coroutine().stack_size() * std::mem::size_of::<usize>();
        // The coroutine has ended, so this does not wait.
        let Err(payload) = handle.join() else {
            continue;
        };
        if !matches!(
            payload.downcast_ref::<generator::Error>(),
            Some(generator::Error::StackErr)
        ) {
            // A panic or a cancel unwound the coroutine, which dropped (closed) its stream.
            continue;
        }
        OVERFLOWS.fetch_add(1, Ordering::Relaxed);
        crate::server_timing::connection_abandoned();
        let socket_closed = close_abandoned(socket);
        error!(
            "connection coroutine overflowed its stack ({stack_bytes} bytes): socket {socket} {}; \
             no response was sent, and whatever the coroutine held is lost",
            if socket_closed { "closed" } else { "left open" }
        );
        if let Some(hook) = HOOK.get() {
            hook(&ConnectionOverflow {
                socket,
                stack_bytes,
                socket_closed,
            });
        }
    }
}

/// Closes the socket of a connection whose coroutine was abandoned.
#[cfg(unix)]
fn close_abandoned(socket: usize) -> bool {
    use std::os::fd::{FromRawFd, RawFd};
    let Ok(fd) = RawFd::try_from(socket) else {
        return false;
    };
    // SAFETY: `fd` was the descriptor of the `TcpStream` the connection coroutine owned. That
    // coroutine ended with `StackErr`: its stack was abandoned without unwinding, so the stream's
    // destructor did not run and never will. The descriptor is therefore still open, cannot have
    // been given to another file, and has no owner left; this takes the ownership the stream lost.
    let stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
    // Tell the client now rather than when the last byte it sent is acknowledged.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    drop(stream);
    true
}

#[cfg(not(unix))]
fn close_abandoned(_socket: usize) -> bool {
    false
}
