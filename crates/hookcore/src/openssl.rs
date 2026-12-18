//! OpenSSL hooks: `SSL_read`/`SSL_write`/`SSL_connect`/`SSL_accept`, tried
//! across every DLL name OpenSSL has shipped under on Windows — both the
//! legacy pair (`ssleay32.dll`/`libssl32.dll`) and the modern names current
//! OpenSSL 1.1/3.x official Windows builds use.
//!
//! Only reaches processes that dynamically link one of these exact DLL
//! names and call these exact exports. A statically-linked OpenSSL/
//! BoringSSL build (common in Go, Rust, and many C++ apps that vendor
//! their own copy) has no export to hook here at all — `staticssl.rs`'s
//! byte-signature scanning is the fallback for that case, installing
//! through `install_static_write`/`install_static_read` below once it's
//! located and validated a real address by other means. Either path
//! ends up calling the exact same `hooked_ssl_write`/`hooked_ssl_read`
//! bodies — only *finding* the function differs.
//!
//! `SSL_connect`/`SSL_accept` carry no application data themselves (they
//! just drive the handshake), so they're hooked as plain pass-throughs —
//! present as a hook point for future handshake diagnostics, not because they need capturing.
//!
//! Also hooks `SSL_read_ex`/`SSL_write_ex` -- confirmed live 2026-11-07
//! that this isn't a hypothetical: CPython's own `_ssl` module (which
//! dynamically links exactly these DLL names, confirmed live against a
//! real `python.exe` process) never calls legacy `SSL_read`/`SSL_write`
//! at all, only the modern `_ex` pair (OpenSSL 1.1.1+'s recommended API
//! -- out-param byte count instead of encoding it in the return value,
//! so 0-byte reads and errors aren't ambiguous). Without this, *nothing*
//! Python's `ssl`/`smtplib`/`http.client`/etc. send over TLS was ever
//! captured as decrypted plaintext at all -- it fell through entirely to
//! the raw ciphertext `winsock.rs` sees. `SSL_write_ex2` (adds a
//! `uint64_t flags` parameter, OpenSSL 3.0+, mainly for QUIC-stream use)
//! IS now hooked too -- confirmed live 2026-12-05 against OpenSSL's own
//! native QUIC client/server support (`OSSL_QUIC_client_method`/
//! `OSSL_QUIC_server_method`, 3.2+): the bulk of QUIC-stream data still
//! goes through plain `SSL_write_ex`/`SSL_read_ex` (both already hooked
//! above, confirmed capturing this traffic correctly with zero changes),
//! but ending a stream cleanly via `SSL_WRITE_FLAG_CONCLUDE` -- exactly
//! what OpenSSL's own `quic-client-block.c` demo does for its one real
//! request -- goes through `SSL_write_ex2` specifically, and that write
//! was going completely uncaptured before `hooked_ssl_write_ex2` existed.
//! See `crates/testapps/openssl-quic-client`/`openssl-quic-server` for
//! the fixture this was confirmed against. No `SSL_read_ex2` exists in
//! OpenSSL's own header -- the gap was write-only.
//!
//! Also hooks `SSL_do_handshake` -- found chasing a related STARTTLS
//! question (does ReflectHook's "intercept cleartext too" rule, which exists
//! for apps that never encrypt at all, end up catching a *STARTTLS*
//! app's genuine handshake ciphertext as well, since both would be
//! `Source::PlainSocket`?) that CPython's own handshake (driven by
//! `_ssl`'s non-blocking state machine) never calls `SSL_connect`/
//! `SSL_accept` either, same gap as the `_read`/`_write` pair above but
//! for the handshake itself: without this, `resolve_and_alias_socket`
//! (which marks the socket TLS-wrapped, suppressing `winsock.rs`'s own
//! now-redundant view of it -- see `hooks::mark_tls_wrapped_socket`'s
//! doc) never ran until the *first* post-handshake `SSL_read_ex`/
//! `SSL_write_ex`, so the handshake's own `ClientHello`/`ServerHello`/
//! `Finished` ciphertext was still reported as plain, undifferentiated
//! `PlainSocket` noise mixed in with any genuine pre-upgrade plaintext
//! on the same tracked pid -- confirmed live 2026-11-07 against the real
//! `smtp-server`/`smtp-client` fixture. Carries no application data of
//! its own, so it's hooked the same pass-through way as `SSL_connect`/
//! `SSL_accept`.
//!
//! Also hooks `DTLSv1_listen` -- found chasing a real DTLS question (does
//! this project's existing TCP-shaped TLS hooks already cover DTLS too,
//! since OpenSSL's DTLS support goes through this exact same
//! `SSL_read`/`SSL_write`/`SSL_accept`/`SSL_connect` API, just a
//! different `SSL_METHOD`?). Confirmed live 2026-12-07: **yes**, for the
//! standard case -- a custom minimal DTLS fixture
//! (`testapps/openssl-dtls-client`/`-server`, plain `SSL_accept`/
//! `SSL_connect` + `SSL_write_ex`/`SSL_read_ex`, no cookie exchange)
//! needed ZERO new code at all: real handshake, real Application Data
//! captured correctly both directions as `Source::OpenSsl`, zero
//! `PlainSocket` duplicate noise, across several round trips.
//! `DTLSv1_listen` (OpenSSL's own documented, RECOMMENDED cookie-based
//! anti-DoS accept step -- a real function some production DTLS servers
//! call before `SSL_accept`) is hooked defensively here, same
//! pass-through shape as `SSL_do_handshake`, since it's cheap and
//! architecturally consistent with every other handshake-only hook in
//! this file. **Left genuinely open, not resolved**: testing this
//! specific hook against the real `openssl s_server -dtls -listen` CLI
//! tool was inconclusive -- that tool's own internal DTLS accept path
//! never completed a real connection even with hookcore absent entirely
//! (confirmed via its own built-in connection-stats banner reporting
//! "0 server accepts" after a client round-trip that otherwise looked
//! successful from the client's side), so no conclusion about whether
//! this hook actually closes a live gap could be drawn from it one way
//! or the other. Not worth chasing further without a cleaner target.

use crate::hooks::capture_and_maybe_edit;
use retour::GenericDetour;
use shared::{Direction, Source};
use std::sync::OnceLock;

/// Every DLL name an `SSL_*` export might live under on Windows, checked
/// in this order; the first one that resolves in a given process wins
/// (a process only ever has one OpenSSL-compatible library loaded).
///
/// `libssl-4-x64.dll`/`libssl-4.dll` added 2026-12-05 after discovering
/// OpenSSL has already shipped a real, non-beta 4.0 major (confirmed via
/// its own GitHub tags and a real MSYS2-built `libssl-4-x64.dll`/
/// `libcrypto-4-x64.dll` package) -- a silent, total coverage gap for
/// any app built against it that this list simply never anticipated.
/// See `check_openssl`/`latest_openssl_major` in `poller.py` for the new
/// mechanical check added specifically so the NEXT major bump (5.x,
/// someday) gets caught before it ships silently uncovered too, rather
/// than being found by hand again.
const CANDIDATE_MODULES: &[&str] = &[
    "libssl-4-x64.dll",
    "libssl-4.dll",
    "libssl-3-x64.dll",
    "libssl-3.dll",
    "libssl-1_1-x64.dll",
    "libssl-1_1.dll",
    "ssleay32.dll",
    "libssl32.dll",
];

pub(crate) type SslReadFn = unsafe extern "system" fn(*mut core::ffi::c_void, *mut u8, i32) -> i32;
pub(crate) type SslWriteFn = unsafe extern "system" fn(*mut core::ffi::c_void, *const u8, i32) -> i32;
type SslConnectFn = unsafe extern "system" fn(*mut core::ffi::c_void) -> i32;
type SslAcceptFn = unsafe extern "system" fn(*mut core::ffi::c_void) -> i32;
type SslDoHandshakeFn = unsafe extern "system" fn(*mut core::ffi::c_void) -> i32;
/// `int DTLSv1_listen(SSL *s, BIO_ADDR *client)` -- `client` is forwarded
/// verbatim, never dereferenced, same "pointer-sized stand-in" convention
/// winsock.rs/udp.rs already use for `SOCKADDR` parameters this project
/// never needs to inspect.
type SslDtlsv1ListenFn = unsafe extern "system" fn(*mut core::ffi::c_void, *mut core::ffi::c_void) -> i32;
type SslGetFdFn = unsafe extern "system" fn(*const core::ffi::c_void) -> i32;
type SslReadExFn = unsafe extern "system" fn(*mut core::ffi::c_void, *mut u8, usize, *mut usize) -> i32;
type SslWriteExFn = unsafe extern "system" fn(*mut core::ffi::c_void, *const u8, usize, *mut usize) -> i32;
type SslWriteEx2Fn = unsafe extern "system" fn(*mut core::ffi::c_void, *const u8, usize, u64, *mut usize) -> i32;

static READ_HOOK: OnceLock<GenericDetour<SslReadFn>> = OnceLock::new();
static WRITE_HOOK: OnceLock<GenericDetour<SslWriteFn>> = OnceLock::new();
static CONNECT_HOOK: OnceLock<GenericDetour<SslConnectFn>> = OnceLock::new();
static ACCEPT_HOOK: OnceLock<GenericDetour<SslAcceptFn>> = OnceLock::new();
static DO_HANDSHAKE_HOOK: OnceLock<GenericDetour<SslDoHandshakeFn>> = OnceLock::new();
static DTLSV1_LISTEN_HOOK: OnceLock<GenericDetour<SslDtlsv1ListenFn>> = OnceLock::new();
static READ_EX_HOOK: OnceLock<GenericDetour<SslReadExFn>> = OnceLock::new();
static WRITE_EX_HOOK: OnceLock<GenericDetour<SslWriteExFn>> = OnceLock::new();
static WRITE_EX2_HOOK: OnceLock<GenericDetour<SslWriteEx2Fn>> = OnceLock::new();
// Not a hook -- `SSL_get_fd` is called directly, never intercepted. Lazily
// resolved once (from whichever `CANDIDATE_MODULES` entry the real hooks
// above ended up using -- every OpenSSL-compatible build ships it
// alongside `SSL_write`/`SSL_read`, so a second scan is unnecessary but
// harmless if it ever ran before the real hooks did).
static GET_FD_FN: OnceLock<Option<SslGetFdFn>> = OnceLock::new();
// Which `ssl` pointers have already had `resolve_and_alias_socket` run for
// them -- that function's own doc comment explains why this gate exists.
static RESOLVED_SSL_PTRS: OnceLock<std::sync::Mutex<std::collections::HashSet<usize>>> = OnceLock::new();
// `ssl as usize` -> the real underlying socket's fd, for `cached_fd`.
static RESOLVED_FDS: OnceLock<std::sync::Mutex<std::collections::HashMap<usize, i32>>> = OnceLock::new();

/// The real, uninterposed `SSL_get_fd(ssl)` -- the underlying socket an
/// `SSL*` is reading/writing over, as the app itself set it via
/// `SSL_set_fd` before the handshake. `None` if no candidate module
/// exports it (shouldn't happen for any real OpenSSL/BoringSSL build, but
/// every other export lookup here fails open the same way).
fn get_fd(ssl: *mut core::ffi::c_void) -> Option<i32> {
    let f = *GET_FD_FN.get_or_init(|| {
        for module in CANDIDATE_MODULES {
            if let Some(ptr) = crate::hooks::resolve_export(module, "SSL_get_fd") {
                return Some(unsafe { std::mem::transmute_copy(&ptr) });
            }
        }
        None
    });
    let f = f?;
    let fd = unsafe { f(ssl) };
    (fd >= 0).then_some(fd)
}

/// Runs once per `ssl` pointer (first call wins, via `RESOLVED_SSL_PTRS`
/// -- cheap to call from every hook body, not just `SSL_connect`/
/// `SSL_accept`, since an app that skips those or calls them in an order
/// this hook doesn't anticipate still gets covered the first time *any*
/// hook here fires for it): resolves the real underlying socket via
/// `SSL_get_fd`, marks it TLS-wrapped (`hooks::mark_tls_wrapped_socket`,
/// so `winsock.rs` stops reporting its own, now-redundant ciphertext
/// view), and -- the actual STARTTLS fix -- aliases this `ssl`'s own
/// connection identity to that socket's *existing* one via
/// `connections::ConnectionTracker::alias`, if the socket already has
/// tracked history (real plaintext already captured on it before this
/// handshake began: the STARTTLS negotiation itself, e.g. SMTP's `EHLO`/
/// `STARTTLS` exchange). A direct (non-STARTTLS) TLS connection's socket
/// has no such history at this point (its own handshake bytes are the
/// first thing ever sent on it), so `alias` is a no-op there and this
/// `ssl` gets its own fresh identity the first time `next(ssl as usize)`
/// is called, same as before this existed.
fn resolve_and_alias_socket(ssl: *mut core::ffi::c_void) {
    let resolved = RESOLVED_SSL_PTRS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    if !resolved.lock().unwrap().insert(ssl as usize) {
        return; // already resolved for this ssl pointer
    }
    if let Some(fd) = get_fd(ssl) {
        let socket = fd as usize;
        crate::hooks::mark_tls_wrapped_socket(socket);
        crate::connections().alias(ssl as usize, socket);
        // Stashed for `cached_fd` -- each hook body needs this same `fd`
        // later, once it has a real `connection_seq` to cache an address
        // against (not available yet here: for the non-aliased case,
        // `ssl as usize` isn't a tracked `connections()` key until the
        // first real data hook calls `next` on it).
        RESOLVED_FDS
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
            .lock()
            .unwrap()
            .insert(ssl as usize, fd);
    }
}

/// The real underlying socket `resolve_and_alias_socket` already
/// resolved for `ssl`, if any -- fed into `hooks::resolve_and_cache_addr`
/// by each data hook body, so `Matcher::PortEquals`/future `Host`/`Sni`
/// rules can match OpenSSL connections the same way they already can
/// plain-socket ones.
fn cached_fd(ssl: *mut core::ffi::c_void) -> Option<i32> {
    RESOLVED_FDS.get()?.lock().unwrap().get(&(ssl as usize)).copied()
}

unsafe extern "system" fn hooked_ssl_write(ssl: *mut core::ffi::c_void, buf: *const u8, num: i32) -> i32 {
    resolve_and_alias_socket(ssl);
    if !buf.is_null() && num > 0 {
        let original = std::slice::from_raw_parts(buf, num as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(fd) = cached_fd(ssl) {
            crate::hooks::resolve_and_cache_addr(connection_seq, windows::Win32::Networking::WinSock::SOCKET(fd as usize));
        }
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ClientToServer, Source::OpenSsl, original, order_guard,
        ) {
            // Always write from `edited`'s own memory, never back into
            // `buf` -- `SSL_write`'s buffer, like plain `send`'s, is
            // caller-owned, read-only input as far as the API contract
            // goes, so a caller is free to pass a pointer into read-only
            // memory (confirmed live 2026-11-07 via `winsock::hooked_send`
            // hitting the exact same hazard with a `&'static str`
            // literal's bytes). Loop real `SSL_write` calls until the
            // whole edit is out, then report `num` back so the caller
            // sees its own request as fully written -- same fix as
            // `winsock::hooked_send`'s, and also what already avoids the
            // separate truncation bug a same-length-only in-place write
            // would have on a *growing* edit (silently dropping trailing
            // bytes, e.g. a line-delimited protocol's own `\n`, which
            // looks like the connection just stalling).
            let mut total_sent = 0usize;
            while total_sent < edited.len() {
                let n = crate::hooks::wait_for_hook(&WRITE_HOOK).call(
                    ssl,
                    edited.as_ptr().add(total_sent),
                    (edited.len() - total_sent) as i32,
                );
                if n <= 0 {
                    return n;
                }
                total_sent += n as usize;
            }
            return num;
        }
    }
    crate::hooks::wait_for_hook(&WRITE_HOOK).call(ssl, buf, num)
}

unsafe extern "system" fn hooked_ssl_read(ssl: *mut core::ffi::c_void, buf: *mut u8, num: i32) -> i32 {
    resolve_and_alias_socket(ssl);
    let n = crate::hooks::wait_for_hook(&READ_HOOK).call(ssl, buf, num);
    if n > 0 {
        let original = std::slice::from_raw_parts(buf as *const u8, n as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(fd) = cached_fd(ssl) {
            crate::hooks::resolve_and_cache_addr(connection_seq, windows::Win32::Networking::WinSock::SOCKET(fd as usize));
        }
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ServerToClient, Source::OpenSsl, original, order_guard,
        ) {
            // Bounded by `num` (the caller's actual buffer capacity, the
            // only thing it's ever unsafe to write past), not `n` (just
            // how many bytes this particular call happened to receive).
            // `n` is frequently smaller than `num` — the caller usually
            // hands over a buffer sized for the response it expects, not
            // the one call's worth of socket data — so a growing edit
            // was being needlessly truncated back down to the original
            // size even when there was plenty of real room to grow into.
            let written = edited.len().min(num as usize);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), buf, written);
            return written as i32;
        }
    }
    n
}

unsafe extern "system" fn hooked_ssl_connect(ssl: *mut core::ffi::c_void) -> i32 {
    resolve_and_alias_socket(ssl);
    crate::hooks::wait_for_hook(&CONNECT_HOOK).call(ssl)
}

unsafe extern "system" fn hooked_ssl_accept(ssl: *mut core::ffi::c_void) -> i32 {
    resolve_and_alias_socket(ssl);
    crate::hooks::wait_for_hook(&ACCEPT_HOOK).call(ssl)
}

unsafe extern "system" fn hooked_ssl_do_handshake(ssl: *mut core::ffi::c_void) -> i32 {
    resolve_and_alias_socket(ssl);
    crate::hooks::wait_for_hook(&DO_HANDSHAKE_HOOK).call(ssl)
}

/// `DTLSv1_listen` carries no application data of its own, so it's
/// hooked the same pass-through way as `SSL_do_handshake` -- marking the
/// socket via `resolve_and_alias_socket` as early as possible, before
/// its own real cookie-exchange I/O runs. Added defensively (this
/// project's module doc has the full story on why: a plausible, real
/// OpenSSL API some production DTLS servers call, cheap to cover, but
/// NOT confirmed live to close an actual gap -- the one CLI tool tried
/// as a real-world test case didn't complete a connection at the
/// OpenSSL level at all, hooked or not). `DTLSv1_listen` can be called
/// repeatedly on the same listening socket for different, not-yet-
/// validated peers (it returns 0 and keeps listening until a real
/// cookie-verified `ClientHello` arrives), so this may mark a given
/// `ssl`/socket pair before a real connection is confirmed -- harmless,
/// since `resolve_and_alias_socket` already gates on first-call-wins
/// per `ssl` pointer, and `udp.rs`'s own "one socket, many peers, one
/// `connection_seq`" simplification (see its module doc) already
/// assumes exactly this shape for any unconnected UDP socket.
unsafe extern "system" fn hooked_ssl_dtlsv1_listen(ssl: *mut core::ffi::c_void, client: *mut core::ffi::c_void) -> i32 {
    resolve_and_alias_socket(ssl);
    crate::hooks::wait_for_hook(&DTLSV1_LISTEN_HOOK).call(ssl, client)
}

/// `int SSL_write_ex(SSL *ssl, const void *buf, size_t num, size_t
/// *written)` -- returns 1 on success/0 on failure (never a byte count
/// directly), with the actual count written through `written`. Same
/// capture/edit logic and same "never write back into the caller's own
/// buffer" reasoning as `hooked_ssl_write`, just adapted to this
/// contract.
unsafe extern "system" fn hooked_ssl_write_ex(ssl: *mut core::ffi::c_void, buf: *const u8, num: usize, written: *mut usize) -> i32 {
    resolve_and_alias_socket(ssl);
    if !buf.is_null() && num > 0 {
        let original = std::slice::from_raw_parts(buf, num).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(fd) = cached_fd(ssl) {
            crate::hooks::resolve_and_cache_addr(connection_seq, windows::Win32::Networking::WinSock::SOCKET(fd as usize));
        }
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ClientToServer, Source::OpenSsl, original, order_guard,
        ) {
            let mut total_sent = 0usize;
            while total_sent < edited.len() {
                let mut this_written: usize = 0;
                let ok = crate::hooks::wait_for_hook(&WRITE_EX_HOOK).call(
                    ssl,
                    edited.as_ptr().add(total_sent),
                    edited.len() - total_sent,
                    &mut this_written,
                );
                if ok != 1 {
                    // A real failure partway through — `written`'s
                    // contract only ever reports a *successful* count, so
                    // there's nothing sensible to report against the
                    // caller's original `num` either; surface the real
                    // failure as-is, same as `hooked_ssl_write`'s `n <= 0`
                    // case.
                    if !written.is_null() {
                        *written = total_sent;
                    }
                    return ok;
                }
                total_sent += this_written;
            }
            if !written.is_null() {
                *written = num;
            }
            return 1;
        }
    }
    crate::hooks::wait_for_hook(&WRITE_EX_HOOK).call(ssl, buf, num, written)
}

/// `int SSL_write_ex2(SSL *ssl, const void *buf, size_t num, uint64_t
/// flags, size_t *written)` -- same contract as `SSL_write_ex`, plus a
/// `flags` word (currently just `SSL_WRITE_FLAG_CONCLUDE`, which ends a
/// QUIC stream after this write) passed straight through unexamined.
/// Confirmed live 2026-12-05 this is a REAL gap, not a hypothetical:
/// OpenSSL's own `quic-client-block.c` demo -- and this project's own
/// `openssl-quic-client` fixture, modeled on it -- uses `CONCLUDE` to
/// end the one meaningful write of a short-lived QUIC stream, so without
/// this hook that write's plaintext was never captured at all, same
/// shape of gap `SSL_write_ex`'s own addition fixed for CPython. Unlike
/// `SSL_write_ex`, a short/partial write here can't just loop calling
/// itself again with the same `flags` -- a second call with `CONCLUDE`
/// against an already-concluded stream is a logic error, not a retry --
/// so a short write surfaces as a real, reported failure instead of
/// silently retrying; real-world callers write their final chunk in one
/// call anyway (confirmed in both the demo and this project's own
/// fixture), so this hasn't been seen to matter in practice.
unsafe extern "system" fn hooked_ssl_write_ex2(
    ssl: *mut core::ffi::c_void,
    buf: *const u8,
    num: usize,
    flags: u64,
    written: *mut usize,
) -> i32 {
    resolve_and_alias_socket(ssl);
    if !buf.is_null() && num > 0 {
        let original = std::slice::from_raw_parts(buf, num).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(fd) = cached_fd(ssl) {
            crate::hooks::resolve_and_cache_addr(connection_seq, windows::Win32::Networking::WinSock::SOCKET(fd as usize));
        }
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ClientToServer, Source::OpenSsl, original, order_guard,
        ) {
            let mut this_written: usize = 0;
            let ok = crate::hooks::wait_for_hook(&WRITE_EX2_HOOK).call(
                ssl, edited.as_ptr(), edited.len(), flags, &mut this_written,
            );
            if !written.is_null() {
                *written = if ok == 1 { num } else { this_written };
            }
            return ok;
        }
    }
    crate::hooks::wait_for_hook(&WRITE_EX2_HOOK).call(ssl, buf, num, flags, written)
}

/// `int SSL_read_ex(SSL *ssl, void *buf, size_t num, size_t *readbytes)`
/// -- same contract shape as `SSL_write_ex` (1/0, real count through an
/// out-param). Same capture/edit logic as `hooked_ssl_read`, adapted.
unsafe extern "system" fn hooked_ssl_read_ex(ssl: *mut core::ffi::c_void, buf: *mut u8, num: usize, readbytes: *mut usize) -> i32 {
    resolve_and_alias_socket(ssl);
    let ret = crate::hooks::wait_for_hook(&READ_EX_HOOK).call(ssl, buf, num, readbytes);
    if ret == 1 && !readbytes.is_null() {
        let n = *readbytes;
        if n > 0 {
            let original = std::slice::from_raw_parts(buf as *const u8, n).to_vec();
            let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
            if let Some(fd) = cached_fd(ssl) {
                crate::hooks::resolve_and_cache_addr(connection_seq, windows::Win32::Networking::WinSock::SOCKET(fd as usize));
            }
            if let Some(edited) = capture_and_maybe_edit(
                connection_seq, chunk_seq, Direction::ServerToClient, Source::OpenSsl, original, order_guard,
            ) {
                // Same bound as `hooked_ssl_read`: the caller's real
                // buffer capacity (`num`), not just how many bytes this
                // call happened to receive (`n`).
                let out_written = edited.len().min(num);
                std::ptr::copy_nonoverlapping(edited.as_ptr(), buf, out_written);
                *readbytes = out_written;
            }
        }
    }
    ret
}

pub fn install() {
    install_first_available::<SslWriteFn>("SSL_write", hooked_ssl_write, &WRITE_HOOK);
    install_first_available::<SslReadFn>("SSL_read", hooked_ssl_read, &READ_HOOK);
    install_first_available::<SslConnectFn>("SSL_connect", hooked_ssl_connect, &CONNECT_HOOK);
    install_first_available::<SslAcceptFn>("SSL_accept", hooked_ssl_accept, &ACCEPT_HOOK);
    install_first_available::<SslDoHandshakeFn>("SSL_do_handshake", hooked_ssl_do_handshake, &DO_HANDSHAKE_HOOK);
    // Added defensively, not confirmed to close a live gap -- see
    // `hooked_ssl_dtlsv1_listen`'s own doc comment for why.
    install_first_available::<SslDtlsv1ListenFn>("DTLSv1_listen", hooked_ssl_dtlsv1_listen, &DTLSV1_LISTEN_HOOK);
    // Best-effort, independent of the legacy pair above: confirmed live
    // 2026-11-07 that real callers (CPython's own `_ssl` module) use
    // *only* this pair, never the legacy one -- see this file's own
    // module doc for the full story.
    install_first_available::<SslWriteExFn>("SSL_write_ex", hooked_ssl_write_ex, &WRITE_EX_HOOK);
    install_first_available::<SslReadExFn>("SSL_read_ex", hooked_ssl_read_ex, &READ_EX_HOOK);
    // Confirmed live 2026-12-05 against OpenSSL's native QUIC support --
    // see `hooked_ssl_write_ex2`'s own doc comment for the real caller
    // that was missing before this existed. No `SSL_read_ex2` exists in
    // OpenSSL's own header (`grep`-confirmed) -- the gap was write-only.
    install_first_available::<SslWriteEx2Fn>("SSL_write_ex2", hooked_ssl_write_ex2, &WRITE_EX2_HOOK);

    // No dynamically-loaded OpenSSL-compatible DLL covered SSL_write/
    // SSL_read — fall back to `staticssl.rs`'s byte-signature scan
    // against the process's own main executable, for a statically-linked
    // build. SSL_connect/SSL_accept aren't covered this way yet — same
    // shape of work, not done here, and they carry no application data
    // of their own anyway.
    if WRITE_HOOK.get().is_none() || READ_HOOK.get().is_none() {
        crate::staticssl::install();
    }
    // uWebSockets.js's own, separate, statically-linked BoringSSL build
    // is NOT chained here — it lives in a different `.node` addon
    // module, entirely independent of whether Node's own main-module
    // OpenSSL (just checked above) is actually used by the app at all,
    // and needs its own dedicated hook slots for exactly that reason.
    // See `uwebsockets.rs`'s own module doc; it runs as its own
    // top-level entry in `hooks::install_all`, not nested here.
}

pub(crate) fn write_hook_installed() -> bool {
    WRITE_HOOK.get().is_some()
}

pub(crate) fn read_hook_installed() -> bool {
    READ_HOOK.get().is_some()
}

/// Installs the `SSL_write` hook at an address `staticssl.rs` has already
/// located and validated — same hook body, same enable/store/report
/// sequence as the dynamic-export path, just skipping the DLL lookup.
pub(crate) fn install_static_write(source_label: &str, target: SslWriteFn) {
    install_at("SSL_write", source_label, target, hooked_ssl_write, &WRITE_HOOK);
}

/// Same as `install_static_write`, for `SSL_read`.
pub(crate) fn install_static_read(source_label: &str, target: SslReadFn) {
    install_at("SSL_read", source_label, target, hooked_ssl_read, &READ_HOOK);
}

fn install_at<F>(export: &str, source_label: &str, target: F, detour: F, slot: &OnceLock<GenericDetour<F>>)
where
    F: retour::Function + Copy,
{
    match unsafe { GenericDetour::<F>::new(target, detour) } {
        Ok(hook) => {
            if let Err(e) = unsafe { hook.enable() } {
                crate::hooks::report_diagnostic(format!(
                    "failed to enable hook for {export} (via {source_label}): {e}"
                ));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!("hook installed and enabled: {export} (via {source_label})"));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!(
                "failed to create detour for {export} (via {source_label}): {e}"
            ));
        }
    }
}

pub fn uninstall() {
    if let Some(hook) = WRITE_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = READ_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = CONNECT_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = ACCEPT_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = WRITE_EX_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = READ_EX_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = DO_HANDSHAKE_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = DTLSV1_LISTEN_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
}

fn install_first_available<F>(export: &str, detour: F, slot: &OnceLock<GenericDetour<F>>)
where
    F: retour::Function + Copy,
{
    for module in CANDIDATE_MODULES {
        let Some(target_ptr) = crate::hooks::resolve_export(module, export) else {
            continue;
        };
        let target: F = unsafe { std::mem::transmute_copy(&target_ptr) };
        install_at(export, module, target, detour, slot);
        return;
    }
    // Cheap, zero-RE check before falling back to any byte-pattern scan:
    // a statically-linked build (Node's own OpenSSL, confirmed live
    // 2026-11-26) can still re-export this by name from its own main
    // module's PE export table, even with no separate DLL to find above.
    // See `resolve_export_in_main_module`'s own doc comment for the full
    // story and why this is tried before `staticssl.rs`'s scan, not
    // alongside/after it.
    if let Some(target_ptr) = crate::hooks::resolve_export_in_main_module(export) {
        let target: F = unsafe { std::mem::transmute_copy(&target_ptr) };
        install_at(export, "main module", target, detour, slot);
        return;
    }
    // Tried every known DLL name and the main module, none exported
    // it — not an error (doesn't use OpenSSL at all, or statically
    // links it without re-exporting), but still worth a diagnostic:
    // silent here looked identical to "forgot to try" when checking
    // whether this code path even ran.
    crate::hooks::report_diagnostic(format!(
        "{export}: none of the known OpenSSL DLL names (or the main module) export this in this process, skipping"
    ));
}
