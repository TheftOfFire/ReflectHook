//! UDP hooks: `sendto`/`recvfrom` and `WSASendTo`/`WSARecvFrom` on
//! `ws2_32.dll` — the connectionless counterparts to `winsock.rs`'s
//! TCP-oriented `send`/`recv`/`WSASend`/`WSARecv`. Deliberately last on
//! the Phase 2 list (explicitly deprioritized): encrypted TCP interception
//! was the actual goal, and UDP's own traffic is virtually never
//! TLS-wrapped (DTLS is rare in practice), so this is coverage breadth,
//! not a gap in the core feature set.
//!
//! **Correction, 2026-12-05**: that "DTLS is rare" framing undersold how
//! real this already was by the time `rustls_quic`/`quic_go`/
//! `openssl`'s own native-QUIC support landed -- QUIC runs over exactly
//! these same UDP syscalls, and it's the TLS layer the project already
//! hooks for all three. Despite that, these four data hooks never
//! checked `hooks::is_tls_wrapped_socket` the way every one of
//! `winsock.rs`'s TCP hooks does, so a QUIC connection's raw encrypted
//! datagrams were *also* being reported as redundant `Source::PlainSocket`
//! noise alongside the real decrypted capture -- confirmed live testing
//! OpenSSL's native QUIC support (see `openssl.rs`'s own doc), and almost
//! certainly present for `rustls_quic`/`quic_go` too (same hooks, same
//! missing check, never specifically looked for before). Fixed by adding
//! the same `is_exempt_socket(..) || is_tls_wrapped_socket(..)` guard
//! `winsock.rs` already uses, to `hooked_sendto`/`hooked_recvfrom`/
//! `hooked_wsasendto`/`hooked_wsarecvfrom` (not `hooked_wsasendmsg`, which
//! never emitted `PlainSocket` data in the first place -- identity-only).
//!
//! Reuses `Source::PlainSocket` rather than adding a new `Source` variant
//! — these are still plain, unencrypted socket I/O, just connectionless.
//! Connection tracking is also reused as-is (keyed by socket handle via
//! `connections()`), with one simplification worth being explicit about:
//! a single unconnected UDP socket can legitimately `sendto`/`recvfrom`
//! many different remote peers over its lifetime, and this keys all of
//! them to the one `connection_seq` for that socket rather than splitting
//! by peer address. Good enough for the common case (one socket, one
//! peer) and for visibility into the traffic either way; splitting by
//! peer is real follow-up work if it turns out to matter.
//!
//! Only the synchronous-completion path is covered for `WSASendTo`/
//! `WSARecvFrom` — the same deferred/overlapped-completion gap
//! `winsock.rs` used to have for TCP, not retrofitted with the IOCP
//! tracking `overlapped.rs` added there. `sendto`/`recvfrom` have no such
//! gap at all: neither takes an `OVERLAPPED`, so they're always
//! synchronous by definition.

use crate::hooks::capture_and_maybe_edit;
use crate::winsock::{read_wsabuf_array, write_wsabuf_array, WsaBuf};
use retour::GenericDetour;
use shared::{Direction, Source};
use std::sync::OnceLock;
use windows::Win32::Networking::WinSock::SOCKET;

// `to`/`from`/`tolen`/`fromlen` are forwarded verbatim, never dereferenced
// or modified — same convention as `overlapped`/`completion_routine` in
// winsock.rs, using pointer-sized stand-ins instead of chasing the exact
// windows-rs `SOCKADDR`/length types for parameters we never touch.
type SendToFn = unsafe extern "system" fn(SOCKET, *const u8, i32, i32, *const core::ffi::c_void, i32) -> i32;
type RecvFromFn = unsafe extern "system" fn(SOCKET, *mut u8, i32, i32, *mut core::ffi::c_void, *mut i32) -> i32;
type WsaSendToFn = unsafe extern "system" fn(
    SOCKET,
    *const WsaBuf,
    u32,
    *mut u32,
    u32,
    *const core::ffi::c_void,
    i32,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
) -> i32;
type WsaRecvFromFn = unsafe extern "system" fn(
    SOCKET,
    *const WsaBuf,
    u32,
    *mut u32,
    *mut u32,
    *mut core::ffi::c_void,
    *mut i32,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
) -> i32;

// `WSAMSG` (real Win32 layout): name ptr, namelen (padded to 8), lpBuffers
// ptr, dwBufferCount, Control (a `WSABUF`), dwFlags. Added specifically
// because `quinn-udp` (the real socket layer under `quinn`/`h3-client.exe`)
// uses `WSASendMsg` for its send path, not plain `sendto`/`WSASendTo` --
// confirmed via the PE import table (`WSASendMsg` present,
// `sendto`/`WSASendTo` absent from what's actually called at runtime) --
// so `thread_last_socket()` never got set for the send side at all before
// this, leaving `rustls_quic.rs`'s encrypt-direction identity permanently
// on the `self_ptr` fallback even after the receive side was fixed, which
// is what caused chunk numbers to visibly interleave between two
// different counters (confirmed live 2026-11-16).
#[repr(C)]
struct WsaMsg {
    name: *mut core::ffi::c_void,
    namelen: i32,
    _pad: u32,
    lp_buffers: *mut WsaBuf,
    dw_buffer_count: u32,
    _pad2: u32,
    control: WsaBuf,
    dw_flags: u32,
    _pad3: u32,
}

type WsaSendMsgFn = unsafe extern "system" fn(
    SOCKET,
    *mut WsaMsg,
    u32,
    *mut u32,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
) -> i32;

static SENDTO_HOOK: OnceLock<GenericDetour<SendToFn>> = OnceLock::new();
static RECVFROM_HOOK: OnceLock<GenericDetour<RecvFromFn>> = OnceLock::new();
static WSASENDTO_HOOK: OnceLock<GenericDetour<WsaSendToFn>> = OnceLock::new();
static WSARECVFROM_HOOK: OnceLock<GenericDetour<WsaRecvFromFn>> = OnceLock::new();
static WSASENDMSG_HOOK: OnceLock<GenericDetour<WsaSendMsgFn>> = OnceLock::new();

unsafe extern "system" fn hooked_sendto(
    s: SOCKET,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const core::ffi::c_void,
    tolen: i32,
) -> i32 {
    if crate::hooks::is_exempt_socket(s.0) || crate::hooks::is_tls_wrapped_socket(s.0) {
        return crate::hooks::wait_for_hook(&SENDTO_HOOK).call(s, buf, len, flags, to, tolen);
    }
    if !buf.is_null() && len > 0 {
        let original = std::slice::from_raw_parts(buf, len as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(s.0);
        if let Some(remote) = crate::hooks::sockaddr_ptr_to_string(to, tolen) {
            crate::hooks::cache_addr_str(connection_seq, String::new(), remote);
        }
        crate::hooks::record_thread_socket(s);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ClientToServer, Source::PlainSocket, original, order_guard,
        ) {
            // Send from `edited`'s own memory, never back into `buf` --
            // `sendto`'s buffer, like plain `send`'s, is caller-owned,
            // read-only input as far as the API contract goes, so a
            // caller is free to pass a pointer into read-only memory
            // (confirmed live 2026-11-07 via `winsock::hooked_send`
            // hitting the exact same hazard with a `&'static str`
            // literal's bytes). Same framing bound as every other
            // send-shaped hook otherwise: one datagram is one unit,
            // truncate rather than resubmit longer (no loop like TCP's
            // hooks use -- a second `sendto` would be a second, separate
            // datagram, not a continuation).
            let n = edited.len().min(len as usize);
            return crate::hooks::wait_for_hook(&SENDTO_HOOK).call(s, edited.as_ptr(), n as i32, flags, to, tolen);
        }
    }
    crate::hooks::wait_for_hook(&SENDTO_HOOK).call(s, buf, len, flags, to, tolen)
}

unsafe extern "system" fn hooked_recvfrom(
    s: SOCKET,
    buf: *mut u8,
    len: i32,
    flags: i32,
    from: *mut core::ffi::c_void,
    fromlen: *mut i32,
) -> i32 {
    if crate::hooks::is_exempt_socket(s.0) || crate::hooks::is_tls_wrapped_socket(s.0) {
        return crate::hooks::wait_for_hook(&RECVFROM_HOOK).call(s, buf, len, flags, from, fromlen);
    }
    let n = crate::hooks::wait_for_hook(&RECVFROM_HOOK).call(s, buf, len, flags, from, fromlen);
    if n > 0 {
        let original = std::slice::from_raw_parts(buf as *const u8, n as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(s.0);
        if !fromlen.is_null() {
            if let Some(remote) = crate::hooks::sockaddr_ptr_to_string(from, *fromlen) {
                crate::hooks::cache_addr_str(connection_seq, String::new(), remote);
            }
        }
        crate::hooks::record_thread_socket(s);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ServerToClient, Source::PlainSocket, original, order_guard,
        ) {
            let written = edited.len().min(len as usize);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), buf, written);
            return written as i32;
        }
    }
    n
}

unsafe extern "system" fn hooked_wsasendto(
    s: SOCKET,
    buffers: *const WsaBuf,
    buffer_count: u32,
    bytes_sent: *mut u32,
    flags: u32,
    to: *const core::ffi::c_void,
    tolen: i32,
    overlapped: *mut core::ffi::c_void,
    completion_routine: *mut core::ffi::c_void,
) -> i32 {
    if crate::hooks::is_exempt_socket(s.0) || crate::hooks::is_tls_wrapped_socket(s.0) {
        return crate::hooks::wait_for_hook(&WSASENDTO_HOOK)
            .call(s, buffers, buffer_count, bytes_sent, flags, to, tolen, overlapped, completion_routine);
    }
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
        crate::hooks::record_thread_socket(s);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ClientToServer, Source::PlainSocket, original, order_guard,
        ) {
            if overlapped.is_null() {
                // Synchronous: a one-shot substitute pointing at
                // `edited`'s own memory is always safe here, length
                // match or not -- no lifetime concern (this call is
                // guaranteed done reading from it before returning), and
                // no in-place write into the caller's own segments
                // either (their buffer, like plain `send`'s, is
                // caller-owned read-only input as far as the API
                // contract goes, so a caller is free to pass a pointer
                // into read-only memory -- confirmed live 2026-11-07 via
                // `winsock::hooked_send` hitting the exact same hazard
                // with a `&'static str` literal's bytes; a previous
                // version of this code special-cased the length-match
                // case as safe to write in place, which missed this).
                let mut substitute = WsaBuf { len: edited.len() as u32, buf: edited.as_ptr() as *mut u8 };
                let result = crate::hooks::wait_for_hook(&WSASENDTO_HOOK).call(
                    s,
                    &substitute as *const WsaBuf,
                    1,
                    bytes_sent,
                    flags,
                    to,
                    tolen,
                    overlapped,
                    completion_routine,
                );
                let _ = &mut substitute;
                if !bytes_sent.is_null() {
                    *bytes_sent = (*bytes_sent).min(total as u32);
                }
                return result;
            } else {
                // Overlapped: a substitute buffer needs to outlive this
                // call, same as TCP's `winsock::hooked_wsasend` -- which
                // handles that via a heap-allocated buffer freed once a
                // matching completion confirms the kernel is done with
                // it (see `overlapped::track_pending_send`). That
                // tracking is TCP-completion-specific and not wired up
                // for UDP's own send-side completions here, so this
                // path fails open instead (length match or not -- any
                // edit on an overlapped UDP send isn't safe to apply
                // without it) rather than risk a dangling pointer.
                crate::hooks::report_diagnostic(
                    "WSASendTo: can't safely apply an edit to an overlapped send; \
                     forwarding the original, unedited bytes instead"
                        .to_string(),
                );
                if let Some(actually_sent) = read_wsabuf_array(buffers, buffer_count, total) {
                    crate::hooks::report_edit_outcome(
                        connection_seq, chunk_seq, Direction::ClientToServer, Source::PlainSocket, actually_sent,
                    );
                }
            }
        }
    }
    crate::hooks::wait_for_hook(&WSASENDTO_HOOK)
        .call(s, buffers, buffer_count, bytes_sent, flags, to, tolen, overlapped, completion_routine)
}

unsafe extern "system" fn hooked_wsarecvfrom(
    s: SOCKET,
    buffers: *const WsaBuf,
    buffer_count: u32,
    bytes_recvd: *mut u32,
    flags: *mut u32,
    from: *mut core::ffi::c_void,
    fromlen: *mut i32,
    overlapped: *mut core::ffi::c_void,
    completion_routine: *mut core::ffi::c_void,
) -> i32 {
    if crate::hooks::is_exempt_socket(s.0) || crate::hooks::is_tls_wrapped_socket(s.0) {
        return crate::hooks::wait_for_hook(&WSARECVFROM_HOOK)
            .call(s, buffers, buffer_count, bytes_recvd, flags, from, fromlen, overlapped, completion_routine);
    }
    let result = crate::hooks::wait_for_hook(&WSARECVFROM_HOOK)
        .call(s, buffers, buffer_count, bytes_recvd, flags, from, fromlen, overlapped, completion_routine);

    // Only the synchronous-completion path — see module docs. A pending
    // overlapped WSARecvFrom completes later, outside this hook entirely.
    if result != -1 && !bytes_recvd.is_null() {
        let total = *bytes_recvd as usize;
        if let Some(original) = read_wsabuf_array(buffers, buffer_count, total) {
            let (connection_seq, chunk_seq, order_guard) = crate::connections().next(s.0);
            crate::hooks::record_thread_socket(s);
            if let Some(edited) = capture_and_maybe_edit(
                connection_seq,
                chunk_seq,
                Direction::ServerToClient,
                Source::PlainSocket,
                original,
                order_guard,
            ) {
                write_wsabuf_array(buffers, buffer_count, &edited);
                // Bounded by real buffer capacity, not `total` — see
                // `winsock::hooked_wsarecv`'s identical fix.
                let capacity = crate::winsock::wsabuf_capacity(buffers, buffer_count);
                *bytes_recvd = edited.len().min(capacity) as u32;
            }
        }
    }
    result
}

/// Identity-only for now, deliberately not editing: `WSASendMsg` is a
/// genuinely new hook (unlike the other three here, which just extended
/// an existing one with a single `record_thread_socket` call) added
/// specifically to fix QUIC connection-identity correlation for the
/// send direction -- see `WsaMsg`'s own doc comment. Not yet validated
/// for safe editing (growing/shrinking `lpBuffers` here would need the
/// same multi-buffer care `winsock::hooked_wsasend` already took, not
/// assumed to transfer without checking), so this forwards every call
/// completely unmodified and only observes the socket handle.
unsafe extern "system" fn hooked_wsasendmsg(
    s: SOCKET,
    msg: *mut WsaMsg,
    flags: u32,
    bytes_sent: *mut u32,
    overlapped: *mut core::ffi::c_void,
    completion_routine: *mut core::ffi::c_void,
) -> i32 {
    if !crate::hooks::is_exempt_socket(s.0) {
        crate::hooks::record_thread_socket(s);
    }
    let _ = msg;
    crate::hooks::wait_for_hook(&WSASENDMSG_HOOK).call(s, msg, flags, bytes_sent, overlapped, completion_routine)
}

pub fn install() {
    install_one::<SendToFn>("sendto", hooked_sendto, &SENDTO_HOOK);
    install_one::<RecvFromFn>("recvfrom", hooked_recvfrom, &RECVFROM_HOOK);
    install_one::<WsaSendToFn>("WSASendTo", hooked_wsasendto, &WSASENDTO_HOOK);
    install_one::<WsaRecvFromFn>("WSARecvFrom", hooked_wsarecvfrom, &WSARECVFROM_HOOK);
    install_one::<WsaSendMsgFn>("WSASendMsg", hooked_wsasendmsg, &WSASENDMSG_HOOK);
}

pub fn uninstall() {
    if let Some(hook) = SENDTO_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = RECVFROM_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = WSASENDTO_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = WSARECVFROM_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = WSASENDMSG_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
}

fn install_one<F>(export: &str, detour: F, slot: &OnceLock<GenericDetour<F>>)
where
    F: retour::Function + Copy,
{
    let Some(target_ptr) = crate::hooks::resolve_export("ws2_32.dll", export) else {
        crate::hooks::report_diagnostic(format!("ws2_32.dll!{export} not loaded in this process, skipping"));
        return;
    };
    let target: F = unsafe { std::mem::transmute_copy(&target_ptr) };
    match unsafe { GenericDetour::<F>::new(target, detour) } {
        Ok(hook) => {
            if let Err(e) = unsafe { hook.enable() } {
                crate::hooks::report_diagnostic(format!("failed to enable hook for ws2_32.dll!{export}: {e}"));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!("hook installed and enabled: ws2_32.dll!{export}"));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!("failed to create detour for ws2_32.dll!{export}: {e}"));
        }
    }
}
