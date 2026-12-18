//! Winsock hooks: `send`/`recv`, `WSASend`/`WSARecv`, and `closesocket` on
//! `ws2_32.dll`. The plain-socket half of the capture path — no TLS
//! involved, this sees whatever bytes the application itself handed to
//! (or got back from) the kernel. UDP's equivalents
//! (`sendto`/`recvfrom`/`WSASendTo`/`WSARecvFrom`) are in `udp.rs`.
//!
//! `WSASend`/`WSARecv` matter more than `send`/`recv` in practice: almost
//! all real async Windows networking (including `tokio`/`mio`, which is
//! what our own `echo-client`/`echo-server` test fixtures use) goes
//! through them via overlapped I/O, not the plain blocking calls. Found
//! this empirically — injecting into our own tokio-based `echo-client`
//! with only `send`/`recv` hooked produced zero captured traffic, because
//! tokio never calls those exports at all.
//!
//! **`WSARecv`'s deferred-completion path** (the real call returns
//! `WSA_IO_PENDING` because the kernel couldn't complete the read inline)
//! used to be a flat gap. It's handled now: `hooked_wsarecv`
//! hands pending reads off to `overlapped.rs`, which captures them at the
//! matching `GetQueuedCompletionStatus[Ex]` completion instead of at the
//! (never-reached) point this function would otherwise have looked at the
//! buffer. See that module for what's still *not* covered (the rarer
//! APC-callback and wait-on-event completion styles).
//!
//! **`WSASend`'s overlapped case** doesn't need the same completion-side
//! treatment — the caller's buffer already holds the full outbound data
//! at the point `WSASend` is called, so capture/edit happens here,
//! synchronously, before the real call. The one thing it can't safely do
//! is *change the length* of an overlapped send's data (see
//! `hooked_wsasend`): that would need a substitute buffer kept alive past
//! this function's return, which is exactly the dangling-pointer hazard
//! an earlier version of this hook had. Same-length edits (the common case) have no such problem
//! and work for both the overlapped and synchronous paths.

use crate::hooks::capture_and_maybe_edit;
use retour::GenericDetour;
use shared::{Direction, Source};
use std::sync::OnceLock;
use windows::Win32::Networking::WinSock::{WSAGetLastError, SOCKET};

/// `WSAGetLastError`'s value when a call on an overlapped socket couldn't
/// complete inline and will finish later via the IOCP. Hardcoded rather
/// than chasing windows-rs's exact constant path for this one well-known,
/// stable value (same convention as the raw `BOOL`-as-`i32` returns used
/// throughout this crate).
const WSA_IO_PENDING: i32 = 997;

type SendFn = unsafe extern "system" fn(SOCKET, *const u8, i32, i32) -> i32;
type RecvFn = unsafe extern "system" fn(SOCKET, *mut u8, i32, i32) -> i32;

/// ABI-compatible with the real `WSABUF` (`{len: u32, buf: PSTR}` —
/// `PSTR` is itself `#[repr(transparent)]` over `*mut u8`); defined here
/// directly rather than imported so the hook signatures below don't need
/// to chase windows-rs's exact wrapper types for parameters we either
/// read byte-for-byte or never touch at all.
#[repr(C)]
pub(crate) struct WsaBuf {
    pub(crate) len: u32,
    pub(crate) buf: *mut u8,
}

// `overlapped`/`completion_routine` are forwarded verbatim, never
// dereferenced or called by us, so `*mut c_void` (same ABI as the real
// `*mut OVERLAPPED` / `LPWSAOVERLAPPED_COMPLETION_ROUTINE`, both
// pointer-sized) is used in place of chasing those exact windows-rs types.
type WsaSendFn = unsafe extern "system" fn(
    SOCKET,
    *const WsaBuf,
    u32,
    *mut u32,
    u32,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
) -> i32;
type WsaRecvFn = unsafe extern "system" fn(
    SOCKET,
    *const WsaBuf,
    u32,
    *mut u32,
    *mut u32,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
) -> i32;

type CloseSocketFn = unsafe extern "system" fn(SOCKET) -> i32;

static SEND_HOOK: OnceLock<GenericDetour<SendFn>> = OnceLock::new();
static RECV_HOOK: OnceLock<GenericDetour<RecvFn>> = OnceLock::new();
static WSASEND_HOOK: OnceLock<GenericDetour<WsaSendFn>> = OnceLock::new();
static WSARECV_HOOK: OnceLock<GenericDetour<WsaRecvFn>> = OnceLock::new();
static CLOSESOCKET_HOOK: OnceLock<GenericDetour<CloseSocketFn>> = OnceLock::new();

/// Capture bound (0x4000 = 16KB) — concatenates
/// `SECBUFFER`-style scatter/gather segments up to this total.
const MAX_CAPTURE: usize = 0x4000;

/// Sum of every segment's own declared capacity — the true upper bound
/// for how large a recv-direction edit can grow and still be written
/// safely, as opposed to how many bytes a particular call happened to
/// receive.
pub(crate) unsafe fn wsabuf_capacity(buffers: *const WsaBuf, count: u32) -> usize {
    if buffers.is_null() || count == 0 {
        return 0;
    }
    std::slice::from_raw_parts(buffers, count as usize)
        .iter()
        .map(|b| b.len as usize)
        .sum()
}

pub(crate) unsafe fn read_wsabuf_array(buffers: *const WsaBuf, count: u32, total: usize) -> Option<Vec<u8>> {
    if buffers.is_null() || count == 0 || total == 0 || total > MAX_CAPTURE {
        return None;
    }
    let bufs = std::slice::from_raw_parts(buffers, count as usize);
    let mut out = Vec::with_capacity(total);
    let mut remaining = total;
    for b in bufs {
        if remaining == 0 {
            break;
        }
        let n = (b.len as usize).min(remaining);
        if n > 0 && !b.buf.is_null() {
            out.extend_from_slice(std::slice::from_raw_parts(b.buf, n));
        }
        remaining -= n;
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Writes `edited` back across the WSABUF array in place, each segment
/// bounded by its own original `len` — same never-grow-past-capacity rule
/// as every other hook here, since `buf` points into memory the caller
/// (or the kernel, for recv) owns at a fixed size.
pub(crate) unsafe fn write_wsabuf_array(buffers: *const WsaBuf, count: u32, edited: &[u8]) {
    if buffers.is_null() || count == 0 {
        return;
    }
    let bufs = std::slice::from_raw_parts(buffers, count as usize);
    let mut remaining = edited;
    for b in bufs {
        if remaining.is_empty() {
            break;
        }
        let n = remaining.len().min(b.len as usize);
        if n > 0 && !b.buf.is_null() {
            std::ptr::copy_nonoverlapping(remaining.as_ptr(), b.buf, n);
        }
        remaining = &remaining[n..];
    }
}

/// Fires a one-time diagnostic the first time each hook is actually
/// *entered* (not just installed) — added purely for debugging whether a
/// hook is being installed but never called vs. being called and
/// silently failing somewhere past that point.
fn mark_first_call(flag: &std::sync::atomic::AtomicBool, label: &str) {
    if !flag.swap(true, std::sync::atomic::Ordering::Relaxed) {
        crate::hooks::report_diagnostic(format!("{label} hook fired for the first time"));
    }
}
static SEND_CALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static RECV_CALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static WSASEND_CALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static WSARECV_CALLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

unsafe extern "system" fn hooked_send(s: SOCKET, buf: *const u8, len: i32, flags: i32) -> i32 {
    if crate::hooks::is_exempt_socket(s.0) || crate::hooks::is_tls_wrapped_socket(s.0) {
        return crate::hooks::wait_for_hook(&SEND_HOOK).call(s, buf, len, flags);
    }
    mark_first_call(&SEND_CALLED, "send");
    if !buf.is_null() && len > 0 {
        let original = std::slice::from_raw_parts(buf, len as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(s.0);
        crate::hooks::resolve_and_cache_addr(connection_seq, s);
        crate::hooks::record_thread_socket(s);
        crate::hooks::maybe_cache_sni(connection_seq, &original);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ClientToServer, Source::PlainSocket, original, order_guard,
        ) {
            // Always send from `edited`'s own memory, even when its
            // length matches the caller's `len` exactly -- never write
            // *into* `buf` itself. `send`'s buffer is caller-owned,
            // read-only input as far as the API contract goes (unlike
            // `recv`'s, which the OS itself writes into, so it's
            // guaranteed writable); a caller is free to pass a pointer
            // into read-only memory (a `&'static str` literal's bytes,
            // notably -- confirmed live 2026-11-07, crashed outright on
            // a same-length Forward of literal-backed data, intermittent
            // depending on where the literal happened to land in
            // .rodata, which is exactly what made this easy to miss
            // until a test harness happened to pass one). There's no
            // dangling-pointer hazard in looping from `edited` here:
            // plain `send` has no `OVERLAPPED` parameter, so it's always
            // synchronous — the real call is guaranteed done reading
            // from our buffer before it returns. But there IS a
            // contract to respect on the *return value*: the caller
            // (found the hard way — a `mid > len` panic inside tokio's
            // own `write_all`) tracks how many bytes of *its* buffer
            // were consumed by subtracting our return value from `len`.
            // Handing back the real call's own count against a
            // differently-sized buffer breaks that: larger than `len`
            // panics the caller outright; smaller than `len` makes it
            // retry with the *original* buffer's leftover bytes, mixing
            // edited and unedited content in one message. Driving the
            // full edited content out ourselves in a loop of real `send`
            // calls, then reporting back exactly `len` — "fully consumed
            // what you asked for" — keeps the caller's bookkeeping
            // intact regardless of how many bytes the edit actually took
            // on the wire.
            let mut total_sent = 0usize;
            while total_sent < edited.len() {
                let n = crate::hooks::wait_for_hook(&SEND_HOOK).call(
                    s,
                    edited.as_ptr().add(total_sent),
                    (edited.len() - total_sent) as i32,
                    flags,
                );
                if n <= 0 {
                    // A real failure partway through an edited send —
                    // nothing sensible to report against the caller's
                    // original `len` either; surface the real error.
                    return n;
                }
                total_sent += n as usize;
            }
            return len;
        }
    }
    crate::hooks::wait_for_hook(&SEND_HOOK).call(s, buf, len, flags)
}

unsafe extern "system" fn hooked_recv(s: SOCKET, buf: *mut u8, len: i32, flags: i32) -> i32 {
    if crate::hooks::is_exempt_socket(s.0) || crate::hooks::is_tls_wrapped_socket(s.0) {
        return crate::hooks::wait_for_hook(&RECV_HOOK).call(s, buf, len, flags);
    }
    mark_first_call(&RECV_CALLED, "recv");
    let n = crate::hooks::wait_for_hook(&RECV_HOOK).call(s, buf, len, flags);
    if n > 0 {
        let original = std::slice::from_raw_parts(buf as *const u8, n as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(s.0);
        crate::hooks::resolve_and_cache_addr(connection_seq, s);
        crate::hooks::record_thread_socket(s);
        crate::hooks::maybe_cache_sni(connection_seq, &original);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ServerToClient, Source::PlainSocket, original, order_guard,
        ) {
            // Same bound, mirrored: the caller's buffer is only `len`
            // bytes, so an edit can't grow past what they allocated to
            // receive into.
            let written = edited.len().min(len as usize);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), buf, written);
            return written as i32;
        }
    }
    n
}

unsafe extern "system" fn hooked_wsasend(
    s: SOCKET,
    buffers: *const WsaBuf,
    buffer_count: u32,
    bytes_sent: *mut u32,
    flags: u32,
    overlapped: *mut core::ffi::c_void,
    completion_routine: *mut core::ffi::c_void,
) -> i32 {
    if crate::hooks::is_exempt_socket(s.0) || crate::hooks::is_tls_wrapped_socket(s.0) {
        return crate::hooks::wait_for_hook(&WSASEND_HOOK).call(s, buffers, buffer_count, bytes_sent, flags, overlapped, completion_routine);
    }
    mark_first_call(&WSASEND_CALLED, "WSASend");
    let total: usize = if buffers.is_null() {
        0
    } else {
        std::slice::from_raw_parts(buffers, buffer_count as usize)
            .iter()
            .map(|b| b.len as usize)
            .sum()
    };

    if let Some(original) = read_wsabuf_array(buffers, buffer_count, total) {
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(s.0);
        crate::hooks::resolve_and_cache_addr(connection_seq, s);
        crate::hooks::record_thread_socket(s);
        crate::hooks::maybe_cache_sni(connection_seq, &original);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ClientToServer, Source::PlainSocket, original, order_guard,
        ) {
            // Never write an edit *into* the caller's own segments, even
            // when its length matches `total` exactly -- a previous
            // version of this code special-cased that as "the common
            // case, and the only one that's unconditionally safe,"
            // reasoning that no new buffer needing its own lifetime
            // tracking was introduced. That missed a real hazard: the
            // caller's segments are `send`-style input, which the API
            // only ever treats as read-only, so there's no guarantee
            // they're actually *writable* memory -- confirmed live
            // 2026-11-07 crashing outright on a same-length Forward
            // backed by a `&'static str` literal's bytes (`.rodata`).
            // Both branches below already build their own, genuinely
            // writable substitute from `edited`'s own memory regardless
            // of whether the length happens to match, so folding the
            // same-length case into them (rather than keeping it as a
            // separate branch) fixes this for every case uniformly.
            if overlapped.is_null() {
                // No OVERLAPPED: always synchronous, so `edited` only
                // needs to stay alive for the duration of this function,
                // which it does. But "synchronous" doesn't mean "fully
                // consumed in one call": a non-blocking socket can
                // legitimately send only part of the substitute buffer
                // and return. A single call plus a `.min(total)` clamp
                // would silently drop the unsent remainder — the exact
                // truncation bug found (and fixed) in
                // `openssl::hooked_ssl_write` — so loop the same way
                // `hooked_send` does until the whole edit is out, then
                // report back `total` ("fully consumed what you asked
                // for").
                let mut total_sent = 0usize;
                loop {
                    if total_sent >= edited.len() {
                        if !bytes_sent.is_null() {
                            *bytes_sent = total as u32;
                        }
                        return 0;
                    }
                    let substitute = WsaBuf {
                        len: (edited.len() - total_sent) as u32,
                        buf: edited.as_ptr().add(total_sent) as *mut u8,
                    };
                    let result = crate::hooks::wait_for_hook(&WSASEND_HOOK).call(
                        s,
                        &substitute as *const WsaBuf,
                        1,
                        bytes_sent,
                        flags,
                        overlapped,
                        completion_routine,
                    );
                    if result != 0 {
                        // A real failure partway through — nothing sensible
                        // to report against the caller's original `total`
                        // either; surface the real error as-is.
                        return result;
                    }
                    let sent_this_call = if bytes_sent.is_null() { 0 } else { *bytes_sent as usize };
                    if sent_this_call == 0 {
                        // Success with nothing actually sent shouldn't
                        // happen for a non-empty buffer, but looping
                        // forever on it would be worse than giving up —
                        // report what genuinely made it out.
                        if !bytes_sent.is_null() {
                            *bytes_sent = total_sent.min(total) as u32;
                        }
                        return 0;
                    }
                    total_sent += sent_this_call;
                }
            } else {
                // Overlapped (any length, including unchanged): needs a
                // substitute buffer sized to the edit, and that
                // substitute has to outlive this call — the kernel may
                // still be reading from it after we return, same as any
                // overlapped send.
                // Heap-allocate it and hand ownership to `overlapped.rs`,
                // which frees it once the matching completion confirms
                // the kernel is actually done — rather than the old
                // stack-local substitute, which was a dangling-pointer
                // hazard the instant the real call returned pending.
                let boxed_buffer: Box<[u8]> = edited.into_boxed_slice();
                let data_ptr = boxed_buffer.as_ptr() as *mut u8;
                let data_len = boxed_buffer.len() as u32;
                let boxed_wsabuf = Box::new(WsaBuf { len: data_len, buf: data_ptr });
                let wsabuf_ptr: *const WsaBuf = &*boxed_wsabuf;

                let result = crate::hooks::wait_for_hook(&WSASEND_HOOK).call(
                    s, wsabuf_ptr, 1, bytes_sent, flags, overlapped, completion_routine,
                );
                let err = WSAGetLastError().0;

                if result == -1 && err == WSA_IO_PENDING {
                    // Still in flight — ownership moves to overlapped.rs;
                    // it'll free both allocations once the real
                    // completion arrives.
                    crate::overlapped::track_pending_send(overlapped, boxed_wsabuf, boxed_buffer);
                } else {
                    // Completed synchronously (success or a real error,
                    // not pending) — the kernel is already done with
                    // these, safe to drop immediately.
                    drop(boxed_wsabuf);
                    drop(boxed_buffer);
                    if result == 0 && !bytes_sent.is_null() {
                        *bytes_sent = (*bytes_sent).min(data_len);
                    }
                }
                return result;
            }
        }
    }
    crate::hooks::wait_for_hook(&WSASEND_HOOK).call(s, buffers, buffer_count, bytes_sent, flags, overlapped, completion_routine)
}

unsafe extern "system" fn hooked_wsarecv(
    s: SOCKET,
    buffers: *const WsaBuf,
    buffer_count: u32,
    bytes_recvd: *mut u32,
    flags: *mut u32,
    overlapped: *mut core::ffi::c_void,
    completion_routine: *mut core::ffi::c_void,
) -> i32 {
    if crate::hooks::is_exempt_socket(s.0) || crate::hooks::is_tls_wrapped_socket(s.0) {
        return crate::hooks::wait_for_hook(&WSARECV_HOOK).call(s, buffers, buffer_count, bytes_recvd, flags, overlapped, completion_routine);
    }
    mark_first_call(&WSARECV_CALLED, "WSARecv");
    let result = crate::hooks::wait_for_hook(&WSARECV_HOOK).call(s, buffers, buffer_count, bytes_recvd, flags, overlapped, completion_routine);

    if result == -1 {
        // SOCKET_ERROR: either a real failure, or — the common case for
        // an overlapped socket — WSA_IO_PENDING, meaning the kernel will
        // fill the caller's buffer later and signal completion through
        // the IOCP. Hand it to `overlapped.rs` to pick up there instead
        // of giving up on it; nothing to do here either way since the
        // buffer isn't filled yet.
        if !overlapped.is_null() && WSAGetLastError().0 == WSA_IO_PENDING {
            crate::overlapped::track_pending_recv(overlapped, s.0, buffers, buffer_count);
        }
        return result;
    }

    // Synchronous-completion fast path: the kernel filled the buffer
    // inline before this call returned.
    if !bytes_recvd.is_null() {
        let total = *bytes_recvd as usize;
        if let Some(original) = read_wsabuf_array(buffers, buffer_count, total) {
            let (connection_seq, chunk_seq, order_guard) = crate::connections().next(s.0);
            crate::hooks::resolve_and_cache_addr(connection_seq, s);
            crate::hooks::record_thread_socket(s);
            crate::hooks::maybe_cache_sni(connection_seq, &original);
            if let Some(edited) = capture_and_maybe_edit(
                connection_seq,
                chunk_seq,
                Direction::ServerToClient,
                Source::PlainSocket,
                original,
                order_guard,
            ) {
                write_wsabuf_array(buffers, buffer_count, &edited);
                // Bounded by the caller's real total buffer capacity
                // (every segment's own `len`, which `write_wsabuf_array`
                // already respects per-segment), not `total` — how many
                // bytes this one call happened to receive, frequently
                // smaller than the room actually available to grow a
                // longer edit into.
                let capacity = wsabuf_capacity(buffers, buffer_count);
                *bytes_recvd = edited.len().min(capacity) as u32;
            }
        }
    }
    result
}

unsafe extern "system" fn hooked_closesocket(s: SOCKET) -> i32 {
    if crate::hooks::is_exempt_socket(s.0) {
        return crate::hooks::wait_for_hook(&CLOSESOCKET_HOOK).call(s);
    }
    let result = crate::hooks::wait_for_hook(&CLOSESOCKET_HOOK).call(s);
    if result == 0 {
        crate::hooks::report_connection_closed(s.0);
    }
    result
}

pub fn install() {
    install_one::<SendFn>("ws2_32.dll", "send", hooked_send, &SEND_HOOK);
    install_one::<RecvFn>("ws2_32.dll", "recv", hooked_recv, &RECV_HOOK);
    install_one::<WsaSendFn>("ws2_32.dll", "WSASend", hooked_wsasend, &WSASEND_HOOK);
    install_one::<WsaRecvFn>("ws2_32.dll", "WSARecv", hooked_wsarecv, &WSARECV_HOOK);
    install_one::<CloseSocketFn>("ws2_32.dll", "closesocket", hooked_closesocket, &CLOSESOCKET_HOOK);
}

pub fn uninstall() {
    if let Some(hook) = SEND_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = RECV_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = WSASEND_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = WSARECV_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = CLOSESOCKET_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
}

fn install_one<F>(module: &str, export: &str, detour: F, slot: &OnceLock<GenericDetour<F>>)
where
    F: retour::Function + Copy,
{
    let Some(target_ptr) = crate::hooks::resolve_export(module, export) else {
        crate::hooks::report_diagnostic(format!("{module}!{export} not loaded in this process, skipping"));
        return;
    };
    let target: F = unsafe { std::mem::transmute_copy(&target_ptr) };
    match unsafe { GenericDetour::<F>::new(target, detour) } {
        Ok(hook) => {
            if let Err(e) = unsafe { hook.enable() } {
                crate::hooks::report_diagnostic(format!("failed to enable hook for {module}!{export}: {e}"));
                return;
            }
            // Store the hook *before* reporting anything else: the real
            // function is already rerouted to our detour the instant
            // `.enable()` returns, so any `report_diagnostic` call made
            // before `slot.set()` would have its own `send()` land in
            // our hook body while it's still looking up a trampoline that
            // isn't stored yet. Minimizes how often that window gets
            // hit from *this* module's own diagnostic, but doesn't
            // close it against a concurrently-installing *other*
            // module's — every hook body now calls `hooks::wait_for_hook`
            // rather than unwrapping directly, which is what actually
            // closes it. Found by hitting the panic for real, not by
            // inspection — see that function's own doc for the fuller
            // story.
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!("hook installed and enabled: {module}!{export}"));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!("failed to create detour for {module}!{export}: {e}"));
        }
    }
}
