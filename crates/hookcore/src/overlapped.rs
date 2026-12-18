//! Captures the *deferred*-completion half of overlapped `WSARecv` —
//! the gap `winsock.rs` used to leave flat. When `WSARecv` returns
//! `WSA_IO_PENDING`, the caller's buffer isn't filled until the matching
//! completion is picked up later, most commonly through an I/O completion
//! port via `GetQueuedCompletionStatus`/`GetQueuedCompletionStatusEx`.
//! This module hooks both of those, tracks outstanding overlapped reads
//! by their `OVERLAPPED*` (registered from `winsock::hooked_wsarecv` at
//! the point the real call comes back pending), and captures/edits at
//! the point a tracked one actually completes.
//!
//! Scope: IOCP only — the dominant completion mechanism for
//! high-performance Windows networking (what `tokio`/`mio`, .NET async
//! sockets, Go's netpoller, and `libuv` all use on Windows). The two
//! rarer alternatives — an APC completion routine (the
//! `lpCompletionRoutine` parameter), or waiting on the `OVERLAPPED`'s own
//! event handle via `WSAGetOverlappedResult` — aren't covered. Same
//! shape of work, not done here.
//!
//! Overlapped *sends whose edit doesn't change length* don't need an
//! equivalent here either — see `winsock.rs`'s module docs for why
//! `WSASend` handles that case entirely at the call site instead, writing
//! into the caller's own buffer in place.
//!
//! A length-*changing* edit on an overlapped send is different: it needs
//! a substitute buffer (and a substitute single-element `WSABUF` array
//! describing it) sized to the edit rather than the original, and that
//! substitute has to remain valid for as long as the real send does —
//! which, overlapped, can outlast the hook call that creates it. This
//! module tracks those substitute allocations by their `OVERLAPPED*` too
//! (`track_pending_send`), the same way it tracks pending reads, and
//! frees them once the matching completion arrives — by then the kernel
//! is done reading from them.

use crate::hooks::capture_and_maybe_edit;
use crate::winsock::{read_wsabuf_array, write_wsabuf_array, WsaBuf};
use retour::GenericDetour;
use shared::{Direction, Source};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use windows::Win32::Foundation::HANDLE;

struct PendingRecv {
    socket: usize,
    buffers: *const WsaBuf,
    buffer_count: u32,
}

/// A length-changed overlapped send's substitute allocations, kept alive
/// until the real completion arrives. `buffer` backs `wsabuf.buf`, and
/// `wsabuf` itself is what was passed as `lpBuffers` to the real
/// `WSASend` call — both need to outlive that call, not just the data.
#[allow(dead_code, reason = "both fields exist only to be dropped at the right time")]
struct PendingSend {
    wsabuf: Box<WsaBuf>,
    buffer: Box<[u8]>,
}

// Both `PendingRecv` and `PendingSend` hold raw pointers/boxes that are
// only ever touched later, from this same process, while the caller's
// overlapped operation is still outstanding — the overlapped I/O
// contract already requires the relevant memory stay alive and
// unmodified by anyone else until completion, so moving these across
// threads here is no riskier than the kernel itself doing so. Access to
// both maps is serialized by their `Mutex`.
unsafe impl Send for PendingRecv {}
unsafe impl Send for PendingSend {}

static PENDING: OnceLock<Mutex<HashMap<usize, PendingRecv>>> = OnceLock::new();
static PENDING_SEND: OnceLock<Mutex<HashMap<usize, PendingSend>>> = OnceLock::new();

/// Pre-reserved capacity for both maps below, so the FIRST real insert on
/// the hot path (inside a hooked `WSARecv`/`WSASend` call, on the
/// target's own thread) never has to grow the table and therefore never
/// has to call into the allocator there. Confirmed load-bearing for Go
/// specifically 2026-11-18: an UNRESERVED `HashMap::new()`, whose first
/// `insert` allocates lazily on that same hot path, reliably broke a Go
/// TLS connection (`wsarecv: invalid argument` on the next read,
/// `ECONNRESET` on the peer's next write) on the very first overlapped
/// recv -- isolated via bisection down to this exact allocation, with
/// every other part of the hook body (the real call itself, the
/// `WSAGetLastError` read, a bare passthrough) proven innocent first.
/// Root cause not fully nailed down (plausibly Go's Windows netpoller
/// treating this thread as being inside a "fast," bounded foreign call
/// it doesn't expect to allocate), but avoiding the allocation reliably
/// fixes it. No other stack this project hooks (Rust/C#/etc.) ever
/// showed this — Go-specific.
const PENDING_CAPACITY_HINT: usize = 256;

fn pending() -> &'static Mutex<HashMap<usize, PendingRecv>> {
    PENDING.get_or_init(|| Mutex::new(HashMap::with_capacity(PENDING_CAPACITY_HINT)))
}

fn pending_send() -> &'static Mutex<HashMap<usize, PendingSend>> {
    PENDING_SEND.get_or_init(|| Mutex::new(HashMap::with_capacity(PENDING_CAPACITY_HINT)))
}

/// Called from `winsock::hooked_wsarecv` right after the real call
/// returns `WSA_IO_PENDING` with a non-null `OVERLAPPED*` — records
/// enough to capture the data once the matching completion arrives.
pub fn track_pending_recv(overlapped: *mut core::ffi::c_void, socket: usize, buffers: *const WsaBuf, buffer_count: u32) {
    pending()
        .lock()
        .unwrap()
        .insert(overlapped as usize, PendingRecv { socket, buffers, buffer_count });
}

/// Called from `winsock::hooked_wsasend` right after it issues a
/// length-changed overlapped send with a substitute buffer and the real
/// call returns `WSA_IO_PENDING` — hands over ownership of both
/// allocations so they're freed once (and only once) the real completion
/// confirms the kernel is done reading from them.
pub fn track_pending_send(overlapped: *mut core::ffi::c_void, wsabuf: Box<WsaBuf>, buffer: Box<[u8]>) {
    pending_send()
        .lock()
        .unwrap()
        .insert(overlapped as usize, PendingSend { wsabuf, buffer });
}

type GetQueuedCompletionStatusFn =
    unsafe extern "system" fn(HANDLE, *mut u32, *mut usize, *mut *mut core::ffi::c_void, u32) -> i32;

/// ABI-compatible with the real `OVERLAPPED_ENTRY` (`{lpCompletionKey:
/// ULONG_PTR, lpOverlapped: LPOVERLAPPED, Internal: ULONG_PTR,
/// dwNumberOfBytesTransferred: DWORD}`), defined directly here for the
/// same reason as `winsock::WsaBuf`.
#[repr(C)]
struct OverlappedEntry {
    completion_key: usize,
    overlapped: *mut core::ffi::c_void,
    internal: usize,
    bytes_transferred: u32,
}

type GetQueuedCompletionStatusExFn =
    unsafe extern "system" fn(HANDLE, *mut OverlappedEntry, u32, *mut u32, u32, i32) -> i32;

static GQCS_HOOK: OnceLock<GenericDetour<GetQueuedCompletionStatusFn>> = OnceLock::new();
static GQCSEX_HOOK: OnceLock<GenericDetour<GetQueuedCompletionStatusExFn>> = OnceLock::new();

/// Looks up and forgets a completed overlapped operation. A tracked send
/// just needs its substitute buffers freed (the content was already
/// decided back in `hooked_wsasend`, before the real call); a tracked
/// recv gets captured/edited here, now that the kernel has actually
/// filled its buffer. A given `OVERLAPPED*` is only ever tracked as one
/// or the other at a time, so checking sends first and returning on a
/// hit is enough to tell them apart.
///
/// Returns the real transferred-byte count to report back to the
/// caller when an edit changed it — bounded by the buffers' true total
/// capacity (every segment's own `len`), not by `bytes_transferred`
/// (how many bytes this one completion happened to deliver), the same
/// distinction the synchronous `WSARecv` fast path makes.
unsafe fn complete_one(overlapped: *mut core::ffi::c_void, bytes_transferred: u32) -> Option<u32> {
    if overlapped.is_null() {
        return None;
    }
    if pending_send().lock().unwrap().remove(&(overlapped as usize)).is_some() {
        // Dropped here: frees the boxed WsaBuf and its backing buffer,
        // now that the real WSASend is confirmed done reading from them.
        return None;
    }
    if bytes_transferred == 0 {
        return None;
    }
    let Some(entry) = pending().lock().unwrap().remove(&(overlapped as usize)) else {
        return None;
    };
    let Some(original) = read_wsabuf_array(entry.buffers, entry.buffer_count, bytes_transferred as usize) else {
        return None;
    };
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(entry.socket);
    if let Some(edited) = capture_and_maybe_edit(
        connection_seq, chunk_seq, Direction::ServerToClient, Source::PlainSocket, original, order_guard,
    ) {
        // The app hasn't read the buffer yet at this point — we're
        // running inside its own call to GetQueuedCompletionStatus[Ex],
        // before it returns to the caller — so an in-place edit here is
        // exactly as safe as the synchronous `WSARecv` fast path's.
        write_wsabuf_array(entry.buffers, entry.buffer_count, &edited);
        let capacity = crate::winsock::wsabuf_capacity(entry.buffers, entry.buffer_count);
        return Some(edited.len().min(capacity) as u32);
    }
    None
}

unsafe extern "system" fn hooked_gqcs(
    completion_port: HANDLE,
    bytes_transferred: *mut u32,
    completion_key: *mut usize,
    overlapped: *mut *mut core::ffi::c_void,
    millis: u32,
) -> i32 {
    let result = crate::hooks::wait_for_hook(&GQCS_HOOK)
        .call(completion_port, bytes_transferred, completion_key, overlapped, millis);
    if result != 0 && !overlapped.is_null() {
        let transferred = if bytes_transferred.is_null() { 0 } else { *bytes_transferred };
        if let Some(new_count) = complete_one(*overlapped, transferred) {
            if !bytes_transferred.is_null() {
                *bytes_transferred = new_count;
            }
        }
    }
    result
}

unsafe extern "system" fn hooked_gqcsex(
    completion_port: HANDLE,
    entries: *mut OverlappedEntry,
    count: u32,
    removed: *mut u32,
    millis: u32,
    alertable: i32,
) -> i32 {
    let result = crate::hooks::wait_for_hook(&GQCSEX_HOOK)
        .call(completion_port, entries, count, removed, millis, alertable);
    if result != 0 && !entries.is_null() && !removed.is_null() {
        let n = (*removed as usize).min(count as usize);
        for entry in std::slice::from_raw_parts_mut(entries, n) {
            if let Some(new_count) = complete_one(entry.overlapped, entry.bytes_transferred) {
                entry.bytes_transferred = new_count;
            }
        }
    }
    result
}

/// Called synchronously from `hooks::install_all`, BEFORE any installer
/// (including `winsock::install`, on its own separate thread) runs --
/// see `PENDING_CAPACITY_HINT`'s doc comment for why ordering matters
/// here: both installers run concurrently on their own threads, so
/// eagerly reserving capacity from inside `overlapped::install` itself
/// would still race against `winsock::install` finishing first and a
/// real hot-path call winning the lazy-init race.
pub fn preallocate() {
    let _ = pending();
    let _ = pending_send();
}

pub fn install() {
    install_one::<GetQueuedCompletionStatusFn>("GetQueuedCompletionStatus", hooked_gqcs, &GQCS_HOOK);
    install_one::<GetQueuedCompletionStatusExFn>("GetQueuedCompletionStatusEx", hooked_gqcsex, &GQCSEX_HOOK);
}

pub fn uninstall() {
    if let Some(hook) = GQCS_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = GQCSEX_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
}

fn install_one<F>(export: &str, detour: F, slot: &OnceLock<GenericDetour<F>>)
where
    F: retour::Function + Copy,
{
    let Some(target_ptr) = crate::hooks::resolve_export("kernel32.dll", export) else {
        crate::hooks::report_diagnostic(format!("kernel32.dll!{export} not loaded in this process, skipping"));
        return;
    };
    let target: F = unsafe { std::mem::transmute_copy(&target_ptr) };
    match unsafe { GenericDetour::<F>::new(target, detour) } {
        Ok(hook) => {
            if let Err(e) = unsafe { hook.enable() } {
                crate::hooks::report_diagnostic(format!("failed to enable hook for kernel32.dll!{export}: {e}"));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!("hook installed and enabled: kernel32.dll!{export}"));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!("failed to create detour for kernel32.dll!{export}: {e}"));
        }
    }
}
