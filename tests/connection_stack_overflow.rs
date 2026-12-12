//! A connection whose coroutine overflows its stack must not keep its socket.
//!
//! `generator` abandons a coroutine that runs off its stack: nothing is unwound, so the connection's
//! `TcpStream` is never dropped. Before the connection watcher (`src/conn_watch.rs`) the client of
//! such a connection waited until its own timeout for a response that could not come, and the server
//! kept the descriptor for the life of the process.
//!
//! The service here overflows on `/boom` and answers anything else. The test requires, for each
//! `/boom`: the client sees the connection end (not a timeout), the hook is called, and the server's
//! descriptor is given back; and that the server still answers afterwards.
//!
//! One test, its own process: the hook and the count are process-wide.
//!
//! Run with:
//!     cargo test --test connection_stack_overflow

#![cfg(unix)]

use may_minihttp::{
    connection_overflows, set_connection_overflow_hook, ConnectionOverflow, HttpServer,
    HttpServerWithHeaders, HttpService, HttpServiceFactory, Request, Response,
};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Connections that overflow, per server.
///
/// One, on one server, anywhere but Linux: a process survives only its first overflow on macOS. The
/// second one on the same worker thread ends the process with SIGILL, with or without the watcher
/// (seen on macOS 27.2, arm64, `generator` 0.8.13). `generator`'s handler leaves the signal's
/// alternate stack by switching context instead of returning, which is the likely cause.
const OVERFLOWS: usize = if cfg!(target_os = "linux") { 5 } else { 1 };
/// How long a client waits for the server to end a connection it cannot answer.
const CLIENT_WAIT: Duration = Duration::from_secs(3);

static HOOK_CALLS: AtomicUsize = AtomicUsize::new(0);
static HOOK_CLOSED: AtomicUsize = AtomicUsize::new(0);
static HOOK_STACK_BYTES: AtomicUsize = AtomicUsize::new(0);

fn hook(overflow: &ConnectionOverflow) {
    HOOK_CALLS.fetch_add(1, Ordering::SeqCst);
    if overflow.socket_closed {
        HOOK_CLOSED.fetch_add(1, Ordering::SeqCst);
    }
    HOOK_STACK_BYTES.store(overflow.stack_bytes, Ordering::SeqCst);
}

/// Recurses until the stack is gone. Each frame is larger than a page and written once, so the
/// compiler's stack probe is what reaches the guard page, as it does for a real deep call chain.
#[inline(never)]
#[allow(unconditional_recursion)] // the point: it ends in the stack's guard page
fn recurse(depth: u64) -> u64 {
    let mut frame = std::mem::MaybeUninit::<[u8; 6000]>::uninit();
    let top = frame.as_mut_ptr().cast::<u8>();
    // SAFETY: `top` points at the first byte of `frame`, which is live for this whole call.
    unsafe { top.write_volatile(depth as u8) };
    let below = std::hint::black_box(recurse(depth + 1));
    // SAFETY: as above; the byte was written before the recursive call.
    below + u64::from(unsafe { top.read_volatile() })
}

#[derive(Clone)]
struct Svc;

impl HttpService for Svc {
    fn call(&mut self, req: Request, rsp: &mut Response) -> io::Result<()> {
        if req.path().starts_with("/boom") {
            let depth = recurse(0);
            rsp.body_mut()
                .extend_from_slice(depth.to_string().as_bytes());
        } else {
            rsp.body("ok");
        }
        Ok(())
    }
}

/// The third way to start a server: a service per connection. With two workers every connection's
/// socket number is past the worker count, which `may` 0.3.52 and later refuse as a worker id.
struct Factory;

impl HttpServiceFactory for Factory {
    type Service = Svc;

    fn new_service(&self, _id: usize) -> Svc {
        Svc
    }
}

fn free_addr() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

fn connect(addr: &str) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match TcpStream::connect(addr) {
            Ok(stream) => return stream,
            Err(e) if Instant::now() > deadline => panic!("server at {addr} not reachable: {e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Sends one request and reads until the server ends the connection or `CLIENT_WAIT` passes.
/// `Ok(bytes)` is what the server sent before it ended the connection; `Err` is a timeout (the
/// server left the connection open) or another read error.
fn request(addr: &str, path: &str) -> io::Result<Vec<u8>> {
    let mut stream = connect(addr);
    stream.set_read_timeout(Some(CLIENT_WAIT))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"
    )?;
    let mut received = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(received),
            Ok(n) => {
                received.extend_from_slice(&chunk[..n]);
                // a whole answer: do not wait for the server to close a keep-alive connection
                if received.windows(2).any(|w| w == b"ok") {
                    return Ok(received);
                }
            }
            // a reset is the server ending the connection too
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return Ok(received),
            Err(e) => return Err(e),
        }
    }
}

/// Descriptors this process has open.
fn open_descriptors() -> usize {
    std::fs::read_dir("/dev/fd").map_or(0, Iterator::count)
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `OVERFLOWS` connections overflow on the server at `addr`; every one must be ended, reported and
/// its descriptor given back, and the server must still answer.
fn overflow_and_recover(addr: &str, server: &str) {
    let answer = request(addr, "/ok").unwrap();
    assert!(
        answer.starts_with(b"HTTP/1.1 200"),
        "{server}: /ok before any overflow"
    );

    let descriptors_before = open_descriptors();
    let (overflows_before, calls_before, closed_before) = (
        connection_overflows(),
        HOOK_CALLS.load(Ordering::SeqCst),
        HOOK_CLOSED.load(Ordering::SeqCst),
    );

    for i in 0..OVERFLOWS {
        let started = Instant::now();
        let outcome = request(addr, "/boom");
        let received = outcome.unwrap_or_else(|e| {
            panic!(
                "{server}: connection {i} was still open {:?} after its coroutine overflowed ({e})",
                started.elapsed()
            )
        });
        assert!(
            received.is_empty(),
            "{server}: connection {i} got bytes from a coroutine that overflowed: {:?}",
            String::from_utf8_lossy(&received)
        );
    }

    wait_until("every overflow to be counted", || {
        connection_overflows() == overflows_before + OVERFLOWS as u64
    });
    assert_eq!(
        HOOK_CALLS.load(Ordering::SeqCst),
        calls_before + OVERFLOWS,
        "{server}: hook calls"
    );
    assert_eq!(
        HOOK_CLOSED.load(Ordering::SeqCst),
        closed_before + OVERFLOWS,
        "{server}: sockets the server says it closed"
    );
    assert!(
        HOOK_STACK_BYTES.load(Ordering::SeqCst) >= 16 * 1024,
        "{server}: stack size reported"
    );

    // every client socket is closed by now; what is left open is the server's
    wait_until("the server's descriptors to be given back", || {
        open_descriptors() <= descriptors_before
    });

    let answer = request(addr, "/ok").unwrap();
    assert!(
        answer.starts_with(b"HTTP/1.1 200"),
        "{server}: /ok after the overflows"
    );
}

#[test]
fn overflowed_connection_is_closed_reported_and_its_descriptor_returned() {
    may::config().set_workers(2);
    assert!(set_connection_overflow_hook(hook), "first hook is accepted");
    assert!(
        !set_connection_overflow_hook(hook),
        "a second hook is refused"
    );

    // A service per connection must start at all: see `Factory`.
    let factory_addr = free_addr();
    let _factory = Factory.start(&factory_addr).unwrap();
    let answer = request(&factory_addr, "/ok").unwrap();
    assert!(
        answer.starts_with(b"HTTP/1.1 200"),
        "HttpServiceFactory: /ok"
    );

    let addr = free_addr();
    let _server = HttpServer(Svc).start(&addr).unwrap();
    overflow_and_recover(&addr, "HttpServer");

    if cfg!(target_os = "linux") {
        let addr = free_addr();
        let _server = HttpServerWithHeaders::<_, 32>(Svc).start(&addr).unwrap();
        overflow_and_recover(&addr, "HttpServerWithHeaders");

        overflow_and_recover(&factory_addr, "HttpServiceFactory");
    }
}
