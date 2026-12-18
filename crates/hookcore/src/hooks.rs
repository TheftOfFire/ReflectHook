//! Orchestration: resolving exports to hook, the shared capture/decision
//! round-trip every hook body calls into, and wiring engine messages back
//! to whichever hook call is blocked waiting on one.
//!
//! What's installed today, all proven live: Winsock `send`/`recv`/
//! `WSASend`/`WSARecv`/`closesocket` (`winsock.rs`), the IOCP completion
//! side of overlapped `WSARecv` (`overlapped.rs`), UDP's
//! `sendto`/`recvfrom`/`WSASendTo`/`WSARecvFrom` (`udp.rs`), OpenSSL
//! `SSL_read`/`SSL_write`/`SSL_connect`/`SSL_accept` across both the
//! legacy and modern DLL names, with a byte-signature fallback for
//! statically-linked builds that expose no exports at all
//! (`openssl.rs`/`staticssl.rs`), BoringSSL's public `SSL_read`/`SSL_write`
//! inside Electron's own `NetworkService` process (`electron_aead.rs`),
//! and `CreateProcessA`/`W` for auto-injecting into child processes
//! (`process.rs`).
//!
//! Real, scoped gaps that remain (not guessed-at future work):
//!   - The two rarer overlapped-completion styles `overlapped.rs` doesn't
//!     cover (APC callback, wait-on-event + `WSAGetOverlappedResult`).
//!   - `WSASendTo`/`WSARecvFrom`'s own overlapped/deferred-completion
//!     path (`udp.rs` only covers synchronous completions, same gap
//!     `winsock.rs` used to have for TCP before `overlapped.rs`).
//!
//! Engine → hookcore `Decision`/`Hold` delivery (the engine's
//! `ipc::send_decision` and `ui::App::handle_hook_data`) is wired up now
//! — intercept/edit works for in-process-hooked traffic the same way it
//! already did for the MITM proxy, not just display.

use shared::{ConnectionId, DataEvent, Direction, EngineToHook, HookToEngine, InterceptDecision, Source};
use std::time::Duration;
use windows::core::PCSTR;
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};

/// Socket handles that belong to *our own* IPC connection to the engine,
/// exempted from capture entirely. Without this, hooking `send` globally
/// also hooks hookcore's own outbound IPC traffic (it's a TcpStream too,
/// and `write_all` on it calls the same `send()` export) — the hook body
/// then tries to report what it captured by calling `EngineConnection::
/// send` again, which tries to re-lock the write mutex the outer call
/// already holds on the same thread: an immediate, 100%-deterministic
/// self-deadlock. Found by tracing `hook.enable()` itself (it returned
/// `Ok` every time — the deadlock was one line later, in the very next
/// diagnostic report), not by guessing.
static EXEMPT_SOCKETS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<usize>>> =
    std::sync::OnceLock::new();

fn exempt_sockets() -> &'static std::sync::Mutex<std::collections::HashSet<usize>> {
    EXEMPT_SOCKETS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

/// Call once per raw socket handle that is part of hookcore's own IPC
/// connection to the engine (both the read and write handles, if they're
/// separate OS handles after a clone) — before installing any hooks.
pub fn register_exempt_socket(handle: usize) {
    exempt_sockets().lock().unwrap().insert(handle);
}

/// Checked as the very first thing in every Winsock hook body.
pub fn is_exempt_socket(handle: usize) -> bool {
    exempt_sockets().lock().unwrap().contains(&handle)
}

/// Raw socket handles a TLS layer (currently just `openssl.rs`, via
/// `SSL_get_fd`) has confirmed is now wrapped in TLS — checked by the
/// Winsock hooks (`winsock.rs`) right alongside `is_exempt_socket`, to
/// stop reporting a socket's own `send`/`recv`-level traffic once its
/// *decrypted* view exists via the TLS layer's own hooks. Needed for two
/// reasons, not just tidiness: (1) the raw ciphertext a Winsock hook sees
/// for e.g. `SSL_write`'s own internal `send()` call is pure noise once
/// the same bytes are already visible decrypted; (2) correctness, once
/// `connections::ConnectionTracker::alias` has merged a socket's
/// identity into its TLS layer's own handle (the STARTTLS case) --
/// leaving the raw socket's `next` calls live afterward would mint
/// `chunk_seq` values from an independent counter that collides with the
/// TLS layer's own, since `alias` copies the counter rather than sharing
/// it. A separate set from `EXEMPT_SOCKETS`: that one is a fixed,
/// install-time exemption for hookcore's own IPC socket; this one is
/// discovered at runtime, per-connection, the first time a TLS layer
/// resolves a socket as its own.
static TLS_WRAPPED_SOCKETS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<usize>>> =
    std::sync::OnceLock::new();

fn tls_wrapped_sockets() -> &'static std::sync::Mutex<std::collections::HashSet<usize>> {
    TLS_WRAPPED_SOCKETS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

/// Call once a TLS layer has confirmed `handle` is the raw socket
/// underneath one of its own connections — see `TLS_WRAPPED_SOCKETS`'s
/// own doc comment.
pub fn mark_tls_wrapped_socket(handle: usize) {
    tls_wrapped_sockets().lock().unwrap().insert(handle);
}

/// Checked alongside `is_exempt_socket` as the first thing in every
/// Winsock hook body.
pub fn is_tls_wrapped_socket(handle: usize) -> bool {
    tls_wrapped_sockets().lock().unwrap().contains(&handle)
}

/// Waits (briefly) for `slot` to be populated, in place of `slot.get()
/// .unwrap()` -- every exempt/TLS-wrapped-socket early-return branch in
/// `winsock.rs`/`udp.rs` used to just unwrap directly, which is usually
/// fine (by the time any real traffic flows, installation is long done)
/// but has a real, narrow race: each hook module's own `install_one`-
/// style helper calls `GenericDetour::enable()` *before* storing the
/// hook in its `OnceLock` (confirmed necessary, not just an oversight —
/// see `winsock::install_one`'s own comment), and `.enable()` makes the
/// detour active process-wide, across every thread, the instant it
/// returns. A call landing in that specific window — on any thread, not
/// just the one installing — would see `None` and panic. Confirmed live
/// 2026-11-07: hookcore installs multiple hook modules concurrently on
/// separate threads, and one module's own `report_diagnostic` call
/// (logging that a different export wasn't found) landed in exactly
/// this window for an unrelated module's `send` hook. The window is a
/// handful of instructions wide, so a tight spin (not a sleep) resolves
/// it immediately in every observed case — this is not a general
/// "installation might never finish" wait.
pub fn wait_for_hook<F: retour::Function + Copy>(slot: &std::sync::OnceLock<retour::GenericDetour<F>>) -> &retour::GenericDetour<F> {
    loop {
        if let Some(hook) = slot.get() {
            return hook;
        }
        std::hint::spin_loop();
    }
}

/// How long a hook body will block the target's own thread waiting to
/// hear *anything at all* back from the engine before giving up and
/// forwarding the original, unedited bytes. The wait is bounded rather
/// than infinite: hanging someone else's process indefinitely because
/// the engine is slow, busy, or not running is a worse failure mode than
/// occasionally missing an edit window.
///
/// This is the "is anyone even home" timeout, not the "how long can a
/// human take to edit this" one — see `HELD_TIMEOUT` for that. A rule
/// that doesn't match Intercept gets answered almost instantly (the
/// engine replies the moment it evaluates the rule), so this bound is
/// only ever actually hit when the engine is unreachable or hasn't
/// decided anything yet.
const DECISION_TIMEOUT: Duration = Duration::from_millis(2000);

/// How long a hook body will keep waiting once the engine has confirmed
/// (via `EngineToHook::Hold`) that a human is actually looking at this
/// chunk in the Intercept tab. Generous enough for a real edit, still
/// bounded so someone walking away from the UI — or the engine dying
/// mid-review — doesn't hang the target process forever.
const HELD_TIMEOUT: Duration = Duration::from_secs(600);

/// Each of these targets a disjoint set of functions in a disjoint set of
/// modules/DLLs (own `OnceLock` statics per hook, no shared mutable state
/// between them) — genuinely independent work, so they run in parallel
/// rather than one after another. Found live 2026-10-31: `openssl.rs`'s
/// static Node-signature scan (`staticssl.rs`) is a real, slow, exhaustive
/// memory scan — ~30s *per candidate signature*, run twice (once per
/// known Node version) — and on an Electron process (which will never
/// match either), that cost was being paid serially *before*
/// `electron_aead`'s own near-instant check ever got a chance to run,
/// adding roughly a minute of pure dead time to every Electron
/// injection. Running every `install()` on its own thread turns the
/// total wait into whichever single scan is slowest, not their sum.
/// `install_all` itself already runs on its own dedicated thread (see
/// `lib.rs`'s `on_attach`), so blocking here on `join()` doesn't stall
/// anything else.
pub fn install_all(_engine: &crate::ipc::EngineConnection) {
    // Synchronous, before any installer thread runs (and therefore
    // before any hook can possibly fire) -- see `overlapped::
    // preallocate`'s own doc comment for why this can't just happen
    // inside `overlapped::install` itself.
    crate::overlapped::preallocate();
    let installers: Vec<fn()> = vec![
        crate::winsock::install,
        crate::overlapped::install,
        crate::udp::install,
        crate::openssl::install,
        crate::electron_aead::install,
        crate::cef::install,
        crate::quic_aead::install,
        crate::rustls::install,
        crate::rustls_quic::install,
        crate::go_tls::install,
        crate::quic_go::install,
        crate::libcurl::install,
        crate::uwebsockets::install,
        crate::netty_tcnative::install,
        crate::nss::install,
        crate::mbedtls::install,
        crate::wolfssl::install,
        crate::gnutls::install,
        crate::ngtcp2::install,
        crate::neqo::install,
        crate::lsquic::install,
        crate::protobuf::install,
        crate::process::install,
    ];
    let handles: Vec<_> = installers.into_iter().map(|f| std::thread::spawn(f)).collect();
    for handle in handles {
        // A panic inside one installer's own thread unwinds *there*,
        // not here — `on_attach`'s `catch_unwind` around the call to
        // `install_all` only ever sees panics on this thread, so a
        // panicked installer has to be surfaced explicitly rather than
        // relying on that outer guard to catch it.
        if let Err(payload) = handle.join() {
            let msg = payload
                .downcast_ref::<String>()
                .map(|s| s.as_str())
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("<non-string panic payload>");
            crate::hooks::report_diagnostic(format!("install_all: an installer thread panicked: {msg}"));
        }
    }
}

pub fn uninstall_all() {
    crate::process::uninstall();
    crate::rustls::uninstall();
    crate::rustls_quic::uninstall();
    crate::go_tls::uninstall();
    crate::quic_go::uninstall();
    crate::libcurl::uninstall();
    crate::uwebsockets::uninstall();
    crate::quic_aead::uninstall();
    crate::electron_aead::uninstall();
    crate::cef::uninstall();
    crate::netty_tcnative::uninstall();
    crate::nss::uninstall();
    crate::mbedtls::uninstall();
    crate::wolfssl::uninstall();
    crate::gnutls::uninstall();
    crate::ngtcp2::uninstall();
    crate::neqo::uninstall();
    crate::lsquic::uninstall();
    crate::protobuf::uninstall();
    crate::openssl::uninstall();
    crate::udp::uninstall();
    crate::overlapped::uninstall();
    crate::winsock::uninstall();
}

/// Called from the IPC reader thread whenever the engine sends this
/// hookcore instance a message.
pub fn on_engine_message(msg: EngineToHook) {
    match msg {
        EngineToHook::Decision { connection_seq, chunk_seq, decision } => {
            crate::pending().resolve(
                crate::pending::PendingKey { connection_seq, chunk_seq },
                decision,
            );
        }
        EngineToHook::Hold { connection_seq, chunk_seq } => {
            crate::pending().hold(crate::pending::PendingKey { connection_seq, chunk_seq });
        }
        // Nothing on the hookcore side currently needs the ruleset
        // itself -- every hook round-trips to the engine regardless and
        // lets it apply the rules. The engine still broadcasts this on
        // every rule change/connect for its own reasons (see `ui.rs`'s
        // `broadcast_rules`), so the message stays, just unused here.
        EngineToHook::SyncRules(_rules) => {}
    }
}

/// The one function every hook body calls: report the captured bytes to
/// the engine, then block (bounded) for a decision. `None` means "no
/// engine connected, or it didn't answer in time" — the caller should
/// treat that as "forward the original bytes, untouched." `Some(bytes)`
/// is what should actually go out, whether that's the original content
/// (rule said Forward) or edited content.
pub fn capture_and_maybe_edit(
    connection_seq: u64,
    chunk_seq: u64,
    direction: Direction,
    source: Source,
    bytes: Vec<u8>,
    order_guard: crate::connections::OrderGuard<'_>,
) -> Option<Vec<u8>> {
    capture_and_maybe_edit_quic_impl(connection_seq, chunk_seq, direction, source, bytes, order_guard, None)
}

/// Same as `capture_and_maybe_edit`, plus a `shared::QuicImpl` tag on
/// the resulting `DataEvent` -- see that type's own doc comment for
/// why this exists as a separate function rather than a new required
/// parameter on the one above (every other QUIC/TLS hook module calls
/// that one unchanged; only `ngtcp2.rs`/`neqo.rs` need this one).
pub fn capture_and_maybe_edit_quic_impl(
    connection_seq: u64,
    chunk_seq: u64,
    direction: Direction,
    source: Source,
    bytes: Vec<u8>,
    order_guard: crate::connections::OrderGuard<'_>,
    quic_impl: Option<shared::QuicImpl>,
) -> Option<Vec<u8>> {
    let Some(engine) = crate::ENGINE_CONNECTION.get() else {
        drop(order_guard);
        return None;
    };

    let connection = build_connection_id(connection_seq);
    let transport = transport_for(connection_seq, source);
    let event = DataEvent { connection, source, direction, bytes, chunk_seq, quic_impl, transport };
    let sent = engine.send(&HookToEngine::Data(event));
    // Released the instant the chunk is irreversibly on its way to the
    // engine — must not still be held across the wait below, which can
    // legitimately block for up to `HELD_TIMEOUT` (a human reviewing it
    // in the Intercept tab). Holding it that long would freeze *every*
    // other tracked connection's chunk assignment process-wide for as
    // long as one chunk sits waiting on a person. See `OrderGuard`'s own
    // doc comment for what this lock actually protects.
    drop(order_guard);
    if sent.is_err() {
        return None;
    }

    let key = crate::pending::PendingKey { connection_seq, chunk_seq };
    match crate::pending().wait_for_decision(key, DECISION_TIMEOUT, HELD_TIMEOUT) {
        Some(InterceptDecision::Forward { bytes }) => Some(bytes),
        Some(InterceptDecision::Drop) => Some(Vec::new()),
        None => None,
    }
}

/// `GetModuleHandleA` (never `LoadLibrary` — we only want to hook a
/// library the target process already loaded on its own, not force one
/// into a process that never uses it) + `GetProcAddress`. Returns `None`
/// for "not loaded" or "export not found," which every caller treats as
/// a non-fatal, independently-logged skip, so one missing hook target
/// doesn't abort the rest.
pub fn resolve_export(module: &str, export: &str) -> Option<*const core::ffi::c_void> {
    let module_cstr = std::ffi::CString::new(module).ok()?;
    let export_cstr = std::ffi::CString::new(export).ok()?;
    unsafe {
        let handle = GetModuleHandleA(PCSTR(module_cstr.as_ptr() as *const u8)).ok()?;
        if handle.is_invalid() {
            return None;
        }
        let proc = GetProcAddress(handle, PCSTR(export_cstr.as_ptr() as *const u8));
        proc.map(|p| p as *const core::ffi::c_void)
    }
}

/// Same as `resolve_export`, but against the CURRENT PROCESS's own main
/// executable module, not a named DLL — `GetModuleHandleA(NULL)` is the
/// documented way to get that handle regardless of the host process's
/// own filename (works for `node.exe`, a renamed launcher, anything).
///
/// Found live 2026-11-26: Node statically links its own OpenSSL build
/// into `node.exe` the normal way (no separate DLL to find in
/// `openssl.rs`'s `CANDIDATE_MODULES`), but its build ALSO re-exports
/// `SSL_write`/`SSL_read` (and several variants:
/// `SSL_write_ex`/`SSL_write_ex2`/`SSL_write_early_data`, same for
/// `_read`) from `node.exe`'s own PE export table, with a real, correct
/// RVA (cross-checked byte-for-byte against an independent Ghidra name
/// lookup before trusting this). This had never been tried before this
/// session — every static Node signature in `staticssl.rs`'s
/// `KNOWN_SIGNATURES` was derived via blind byte-pattern RE, under the
/// unchecked assumption that a statically-linked build can only be found
/// that way. A dynamic export-by-name lookup against the main module is
/// dramatically cheaper and more version-resilient than any byte pattern
/// (it survives ANY compiler/toolchain/version change, since it doesn't
/// care how the function was compiled at all) — try this FIRST, before
/// ever falling back to `staticssl.rs`'s scan. Not yet confirmed whether
/// this export has been present across OTHER Node versions/builds, or is
/// specific to this one — check `openssl.rs`'s own diagnostic output
/// live against a real process before assuming either way.
pub fn resolve_export_in_main_module(export: &str) -> Option<*const core::ffi::c_void> {
    let export_cstr = std::ffi::CString::new(export).ok()?;
    unsafe {
        let handle = GetModuleHandleA(PCSTR::null()).ok()?;
        if handle.is_invalid() {
            return None;
        }
        let proc = GetProcAddress(handle, PCSTR(export_cstr.as_ptr() as *const u8));
        proc.map(|p| p as *const core::ffi::c_void)
    }
}

pub fn report_diagnostic(message: String) {
    if let Some(engine) = crate::ENGINE_CONNECTION.get() {
        let _ = engine.send(&HookToEngine::Diagnostic { message });
    } else {
        eprintln!("hookcore: {message}");
    }
}

/// Called by a `BoringSsl` hook body for every *growing* edit it gets
/// back from the engine — regardless of whether it ended up applying it
/// in full, falling back to the original (confirmed live in
/// `electron_aead.rs`: a human-edited HTTP/2 HEADERS frame routinely
/// grows past `SSL_write`'s caller-owned buffer, since the safe
/// re-encoding this project uses can't reach the same compression a real
/// connection's established dynamic-table context does), or silently
/// truncating it. See `shared::HookToEngine::EditOutcome`'s doc comment
/// for why the engine specifically needs this (it never pushes a growing
/// `BoringSsl` edit to its own decoder/display until it hears back, one
/// way or the other) and why no other case needs it at all.
pub fn report_edit_outcome(
    connection_seq: u64,
    chunk_seq: u64,
    direction: Direction,
    source: Source,
    actually_sent: Vec<u8>,
) {
    report_edit_outcome_quic_impl(connection_seq, chunk_seq, direction, source, actually_sent, None)
}

/// Same as `report_edit_outcome`, plus a `shared::QuicImpl` tag -- see
/// `capture_and_maybe_edit_quic_impl`'s own doc comment for why this is
/// a separate function.
pub fn report_edit_outcome_quic_impl(
    connection_seq: u64,
    chunk_seq: u64,
    direction: Direction,
    source: Source,
    actually_sent: Vec<u8>,
    quic_impl: Option<shared::QuicImpl>,
) {
    let Some(engine) = crate::ENGINE_CONNECTION.get() else {
        return;
    };
    let connection = build_connection_id(connection_seq);
    let transport = transport_for(connection_seq, source);
    let event = DataEvent { connection, source, direction, bytes: actually_sent, chunk_seq, quic_impl, transport };
    let _ = engine.send(&HookToEngine::EditOutcome(event));
}

/// Called from a `closesocket` hook once the real close has already
/// succeeded. A no-op for a handle we were never tracking (nothing hooked
/// ever captured data on it) — that keeps this from reporting a close for
/// every socket in the process, only the ones we'd shown something for.
pub fn report_connection_closed(handle: usize) {
    let Some(connection_seq) = crate::connections().forget(handle) else {
        return;
    };
    let Some(engine) = crate::ENGINE_CONNECTION.get() else {
        return;
    };
    let _ = engine.send(&HookToEngine::ConnectionClosed(build_connection_id(connection_seq)));
}

/// TCP vs UDP for `DataEvent::transport`. QUIC is always UDP; anything
/// else is UDP only if its socket was seen to be a datagram socket.
fn transport_for(connection_seq: u64, source: Source) -> shared::Transport {
    if source == Source::Quic || crate::connections().is_udp(connection_seq) {
        shared::Transport::Udp
    } else {
        shared::Transport::Tcp
    }
}

fn build_connection_id(connection_seq: u64) -> ConnectionId {
    let (local_addr, remote_addr) = crate::connections().addr(connection_seq);
    ConnectionId {
        process_id: std::process::id(),
        process_name: current_process_name(),
        local_addr,
        remote_addr,
        remote_host: crate::connections().host(connection_seq),
        seq: connection_seq,
    }
}

fn current_process_name() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "unknown".to_string())
}

/// `thread id -> most recently touched real socket`, via a genuine
/// Winsock `send`/`recv`-shaped call (`winsock.rs`, never exempt/IPC
/// traffic). Consulted by `rustls.rs`/`rustls_quic.rs`, which -- unlike
/// OpenSSL's `SSL*` and its `SSL_get_fd` -- have no API to ask "what
/// socket is this actually wrapping" at all. Keyed by thread, not
/// globally, because the TLS library call is typically made
/// synchronously, on the same thread, immediately around the real
/// socket I/O that carries its ciphertext -- not a guarantee, just the
/// overwhelmingly common real-world shape, same caveat each call site
/// documents.
static THREAD_LAST_SOCKET: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u32, usize>>> = std::sync::OnceLock::new();

fn thread_last_socket_map() -> &'static std::sync::Mutex<std::collections::HashMap<u32, usize>> {
    THREAD_LAST_SOCKET.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Call from every genuine (non-exempt) Winsock send/recv-shaped hook
/// body -- see `THREAD_LAST_SOCKET`'s own doc for why this exists.
pub fn record_thread_socket(socket: windows::Win32::Networking::WinSock::SOCKET) {
    let tid = unsafe { windows::Win32::System::Threading::GetCurrentThreadId() };
    thread_last_socket_map().lock().unwrap().insert(tid, socket.0 as usize);
}

/// The current thread's most recently touched real socket, if any.
pub fn thread_last_socket() -> Option<windows::Win32::Networking::WinSock::SOCKET> {
    let tid = unsafe { windows::Win32::System::Threading::GetCurrentThreadId() };
    thread_last_socket_map()
        .lock()
        .unwrap()
        .get(&tid)
        .map(|&s| windows::Win32::Networking::WinSock::SOCKET(s))
}

/// Resolves and caches `connection_seq`'s real local/remote address via
/// `getsockname`/`getpeername` on `socket`, if not already cached --
/// confirmed live 2026-11-07 that `rules.rs`'s `Matcher::PortEquals`
/// (and, transitively, any future `Host`/`Sni` rule) never matched *any*
/// in-process-hooked connection before this existed, since every one of
/// them always carried an empty `remote_addr` -- the MITM proxy path
/// naturally knows its own peer address, but a hook body previously
/// never resolved one at all. Cheap to call from every hook body on
/// every chunk, not just the first: `connections().has_addr` is a fast
/// lock+lookup, and the real syscalls only run once per connection
/// (`ConnectionTracker::set_addr`'s own `or_insert` is the second,
/// authoritative half of that guarantee, for the unlikely case of two
/// threads racing to resolve the same brand-new connection).
///
/// Needs a real `SOCKET` -- callers that only have an `SSL*`/
/// `CtxtHandle` must resolve the underlying socket themselves first
/// (see `openssl::resolve_and_alias_socket`, which already does this
/// for the STARTTLS alias mechanism and can hand the same `fd` here).
/// UDP's `sendto`/`recvfrom` sockets are typically unconnected, so
/// `getpeername` would just fail there -- `udp.rs` passes the real
/// peer address from its own `to`/`from` parameter instead, via
/// `cache_addr_str` below, not this function.
pub fn resolve_and_cache_addr(connection_seq: u64, socket: windows::Win32::Networking::WinSock::SOCKET) {
    if crate::connections().has_addr(connection_seq) {
        return;
    }
    use windows::Win32::Networking::WinSock::{getpeername, getsockname, SOCKADDR};
    unsafe {
        let mut local_buf = [0u8; 128];
        let mut local_len: i32 = local_buf.len() as i32;
        let local = if getsockname(socket, local_buf.as_mut_ptr() as *mut SOCKADDR, &mut local_len) == 0 {
            sockaddr_to_string(&local_buf, local_len)
        } else {
            None
        };

        let mut remote_buf = [0u8; 128];
        let mut remote_len: i32 = remote_buf.len() as i32;
        let remote = if getpeername(socket, remote_buf.as_mut_ptr() as *mut SOCKADDR, &mut remote_len) == 0 {
            sockaddr_to_string(&remote_buf, remote_len)
        } else {
            None
        };

        crate::connections().set_addr(connection_seq, local.unwrap_or_default(), remote.unwrap_or_default());

        // Same one-time point is the natural place to learn TCP vs UDP:
        // covers DTLS (an `SSL*` over a datagram socket) and connected UDP
        // sockets through `winsock.rs`, with no per-hook changes.
        use windows::Win32::Networking::WinSock::{getsockopt, SOCK_DGRAM, SOL_SOCKET, SO_TYPE};
        let mut sock_type: i32 = 0;
        let mut opt_len: i32 = std::mem::size_of::<i32>() as i32;
        if getsockopt(socket, SOL_SOCKET, SO_TYPE, windows::core::PSTR(&mut sock_type as *mut i32 as *mut u8), &mut opt_len) == 0
            && sock_type == SOCK_DGRAM.0
        {
            crate::connections().mark_udp(connection_seq);
        }
    }
}

/// UDP counterpart to `resolve_and_cache_addr` -- `udp.rs` already has
/// the real peer address on hand (the `to`/`from` parameter every
/// `sendto`/`recvfrom`-shaped call carries explicitly, since UDP
/// sockets used this way are typically unconnected, so `getpeername`
/// doesn't apply), so this just caches an already-known string instead
/// of resolving one from a socket.
pub fn cache_addr_str(connection_seq: u64, local_addr: String, remote_addr: String) {
    // Only `udp.rs` calls this, so the connection is UDP by definition.
    crate::connections().mark_udp(connection_seq);
    if crate::connections().has_addr(connection_seq) {
        return;
    }
    crate::connections().set_addr(connection_seq, local_addr, remote_addr);
}

/// Same parsing `resolve_and_cache_addr` uses internally, exposed for
/// `udp.rs`'s own `sendto`/`recvfrom`-shaped hooks, which already have a
/// real peer address as an explicit parameter on every call (unlike a
/// typically-unconnected UDP socket, where `getpeername` wouldn't give
/// a useful answer the way it does for connected TCP).
pub fn sockaddr_ptr_to_string(ptr: *const core::ffi::c_void, len: i32) -> Option<String> {
    if ptr.is_null() || len <= 0 {
        return None;
    }
    let buf = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    sockaddr_to_string(buf, len)
}

/// Parses a raw `SOCKADDR`-family buffer (as filled by `getsockname`/
/// `getpeername`) into `std::net::SocketAddr`'s own `Display` format
/// (`"ip:port"`, `"[ip]:port"` for IPv6) -- deliberately read by raw
/// byte offset rather than through the `windows` crate's `SOCKADDR_IN`/
/// `SOCKADDR_IN6` struct types, to not depend on their exact generated
/// field names; the `sockaddr`/`sockaddr_in`/`sockaddr_in6` layouts
/// themselves are a stable, documented Win32 ABI.
fn sockaddr_to_string(buf: &[u8], len: i32) -> Option<String> {
    if len < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 23;
    match family {
        AF_INET if len as usize >= 8 => {
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            let ip = std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            Some(std::net::SocketAddr::from((ip, port)).to_string())
        }
        AF_INET6 if len as usize >= 28 => {
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[8..24]);
            let ip = std::net::Ipv6Addr::from(octets);
            Some(std::net::SocketAddr::from((ip, port)).to_string())
        }
        _ => None,
    }
}

/// Opportunistically caches `connection_seq`'s real remote hostname by
/// trying to parse `bytes` as a raw TLS ClientHello carrying an SNI
/// extension -- closes the other half of the gap `resolve_and_cache_addr`
/// left (`Matcher::HostEquals`/`SniEquals` still never matched an
/// in-process-hooked connection, since `getpeername` only ever gives an
/// IP, never the hostname the app actually asked to connect to).
///
/// Only ever worth calling with raw, *undecrypted* bytes -- `winsock.rs`'s
/// `PlainSocket`-source hooks, specifically (`openssl.rs`'s own
/// hooks only ever see already-decrypted plaintext, where there's no
/// ClientHello left to find). Safe to call unconditionally on every
/// `PlainSocket` chunk: `has_host` makes the common case (already
/// resolved, or genuinely not a ClientHello) a cheap no-op, and by the
/// time a socket is confirmed TLS-wrapped (`is_tls_wrapped_socket`),
/// `winsock.rs` has already stopped reporting its chunks at all -- so in
/// practice this only ever does real parsing work during the handshake
/// window, exactly when a ClientHello would appear.
pub fn maybe_cache_sni(connection_seq: u64, bytes: &[u8]) {
    if crate::connections().has_host(connection_seq) {
        return;
    }
    if let Some(host) = extract_sni(bytes) {
        crate::connections().set_host(connection_seq, host);
    }
}

/// Extracts the SNI hostname from a raw TLS ClientHello, if `bytes`
/// starts with one -- best-effort, fails open to `None` on anything
/// that doesn't look like a complete, well-formed ClientHello in a
/// single chunk (a handshake split across multiple `send`/`recv` calls
/// isn't handled; real clients overwhelmingly send their own
/// ClientHello in one `write()`, and `winsock.rs` reports whatever size
/// chunk the real call actually produced).
///
/// Hand-rolled rather than reusing `rustls::server::Acceptor` (what
/// `proxy.rs` already uses for exactly this) to keep hookcore -- a DLL
/// injected into arbitrary target processes -- free of that extra
/// dependency. SNI extraction is a small, well-bounded parsing task
/// (skip past a handful of fixed/length-prefixed fields, then walk one
/// TLV extension list), not a case for pulling in a full TLS stack.
fn extract_sni(bytes: &[u8]) -> Option<String> {
    // TLS record header: content_type(1)=0x16 Handshake, version(2),
    // length(2). Every TLS version's ClientHello is wrapped this way.
    if bytes.len() < 5 || bytes[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
    let record = bytes.get(5..5usize.checked_add(record_len)?)?;

    // Handshake header: msg_type(1)=0x01 ClientHello, length(3, u24).
    if record.len() < 4 || record[0] != 0x01 {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, record[1], record[2], record[3]]) as usize;
    let body = record.get(4..4usize.checked_add(hs_len)?)?;

    let mut pos = 34usize; // legacy_version(2) + random(32)
    let session_id_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(session_id_len)?;

    let cipher_suites_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?.checked_add(cipher_suites_len)?;

    let compression_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(compression_len)?;

    let extensions_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos = pos.checked_add(2)?;
    let extensions = body.get(pos..pos.checked_add(extensions_len)?)?;

    let mut epos = 0usize;
    while epos + 4 <= extensions.len() {
        let ext_type = u16::from_be_bytes([extensions[epos], extensions[epos + 1]]);
        let ext_len = u16::from_be_bytes([extensions[epos + 2], extensions[epos + 3]]) as usize;
        let ext_data = extensions.get(epos + 4..(epos + 4).checked_add(ext_len)?)?;
        if ext_type == 0 {
            // server_name extension: server_name_list length(2), then
            // entries of [name_type(1)=host_name, name_len(2), name].
            // A real ClientHello only ever sends one entry.
            if ext_data.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let list = ext_data.get(2..2usize.checked_add(list_len)?)?;
            if list.len() >= 3 && list[0] == 0 {
                let name_len = u16::from_be_bytes([list[1], list[2]]) as usize;
                let name = list.get(3..3usize.checked_add(name_len)?)?;
                return std::str::from_utf8(name).ok().map(|s| s.to_string());
            }
            return None;
        }
        epos += 4 + ext_len;
    }
    None
}

#[cfg(test)]
mod sni_tests {
    use super::extract_sni;

    /// Builds a real, well-formed ClientHello (record + handshake
    /// headers, all length prefixes computed, not hand-typed hex) with
    /// a single `server_name` extension carrying `host` -- a test
    /// vector constructed the same mechanical way a real TLS stack
    /// would build one, so a passing test actually exercises
    /// `extract_sni`'s field-by-field offset math, not a hand-crafted
    /// shortcut that happens to dodge it.
    fn client_hello_with_sni(host: &str) -> Vec<u8> {
        let mut entry = vec![0u8]; // name_type = host_name
        entry.extend_from_slice(&(host.len() as u16).to_be_bytes());
        entry.extend_from_slice(host.as_bytes());

        let mut server_name_ext = Vec::new();
        server_name_ext.extend_from_slice(&(entry.len() as u16).to_be_bytes());
        server_name_ext.extend_from_slice(&entry);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0u16.to_be_bytes()); // ext type = server_name
        extensions.extend_from_slice(&(server_name_ext.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&server_name_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id_len = 0
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
        body.extend_from_slice(&[0x13, 0x01]); // one cipher suite
        body.push(1); // compression_methods_len
        body.push(0); // compression_methods
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = vec![0x01]; // msg_type = ClientHello
        let hs_len = (body.len() as u32).to_be_bytes();
        handshake.extend_from_slice(&hs_len[1..4]); // u24
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01]; // Handshake, legacy record version
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn extracts_sni_from_a_real_shaped_client_hello() {
        let hello = client_hello_with_sni("example.com");
        assert_eq!(extract_sni(&hello), Some("example.com".to_string()));
    }

    #[test]
    fn trailing_bytes_after_the_record_are_ignored() {
        let mut hello = client_hello_with_sni("reflecthook-test.local");
        hello.extend_from_slice(b"\x17\x03\x03\x00\x05hello"); // a following record
        assert_eq!(extract_sni(&hello), Some("reflecthook-test.local".to_string()));
    }

    #[test]
    fn not_a_handshake_record_returns_none() {
        assert_eq!(extract_sni(b"GET / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn truncated_client_hello_fails_open_instead_of_panicking() {
        let hello = client_hello_with_sni("example.com");
        for cut in 0..hello.len() {
            assert_eq!(extract_sni(&hello[..cut]), None, "cut at {cut} must not panic or fabricate a host");
        }
    }

    #[test]
    fn client_hello_without_sni_returns_none() {
        // Same shape as `client_hello_with_sni`, but with an empty
        // extensions list -- a real, if unusual, ClientHello.
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&0u16.to_be_bytes()); // extensions_len = 0

        let mut handshake = vec![0x01];
        let hs_len = (body.len() as u32).to_be_bytes();
        handshake.extend_from_slice(&hs_len[1..4]);
        handshake.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);

        assert_eq!(extract_sni(&record), None);
    }
}
