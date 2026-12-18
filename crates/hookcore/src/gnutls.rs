//! GnuTLS hooks: `gnutls_record_send`/`gnutls_record_recv`, resolved via
//! the same dynamic-export `CANDIDATE_MODULES` scan `openssl.rs` uses --
//! GnuTLS is a genuinely different, from-scratch TLS implementation (not
//! OpenSSL-derived), but on Windows it ships the same way OpenSSL's
//! modern builds do: a real DLL that plainly EXPORTS its public API by
//! name. Confirmed via a direct PE export-table scan against MSYS2's own
//! `mingw-w64-x86_64-gnutls` package's `libgnutls-30.dll` -- zero RE
//! needed to find these, same discovery class as `nss.rs`/`libcurl.rs`'s
//! dynamic case, not `mbedtls.rs`/`wolfssl.rs`'s byte-signature one.
//!
//! **Real-world consumer confirmed, not just a synthetic fixture**:
//! MSYS2's own `mingw-w64-x86_64-wget` package's `wget.exe`, confirmed
//! via `objdump -p`'s PE import table to dynamically link
//! `libgnutls-30.dll` directly (alongside `libnettle-9.dll`,
//! `libidn2-0.dll`, and the usual MSYS2 runtime DLLs) -- a real,
//! independently-built app, not a from-scratch fixture like
//! `mbedtls.rs`/`wolfssl.rs` needed to write for themselves.
//!
//! **ABI note -- the one real gotcha versus copying `openssl.rs`'s
//! template verbatim**: GnuTLS's public write/read API uses
//! `ssize_t`/`size_t` throughout (`ssize_t gnutls_record_send
//! (gnutls_session_t session, const void *data, size_t sizeofdata)` /
//! `gnutls_record_recv(...)` with the same shape), not OpenSSL's `int`.
//! On Windows x64 that's a 64-bit return value and length, not 32-bit --
//! hooked here as `isize`/`usize`, not `i32`/`u32`. Return value is bytes
//! sent/received, 0 on an orderly EOF (recv only), or a negative
//! `GNUTLS_E_*` error code -- same "non-negative is real progress" shape
//! `openssl.rs`'s loop-until-fully-sent / truncate-to-caller's-buffer
//! patterns already assume, so those patterns apply directly here too,
//! just at the wider width.
//!
//! **Socket resolution**: `gnutls_transport_get_int(session)` is
//! GnuTLS's own direct equivalent of `SSL_get_fd` -- plainly exported,
//! returns the underlying fd straight out. This works because GnuTLS's
//! default push/pull transport is set via `gnutls_transport_set_int`,
//! which stores that same int as both the session's "int" and "ptr"
//! transport fields -- `gnutls_transport_get_ptr` would also work on
//! Windows (a `SOCKET` fits in a pointer), but `_get_int` is the
//! documented, purpose-built accessor and matches `SSL_get_fd`'s role
//! exactly, so it's the one used here.
//!
//! **Handshake hook**: `gnutls_handshake` is hooked as a pass-through
//! (carries no application data of its own) purely so
//! `resolve_and_alias_socket` runs before the handshake's own ciphertext
//! would otherwise show up as undifferentiated `PlainSocket` noise on
//! the same socket -- the same STARTTLS-timing fix `openssl.rs`'s own
//! `SSL_do_handshake` hook documents. Not yet verified live against a
//! real GnuTLS STARTTLS app (this stack's own `wget.exe` fixture is a
//! direct-HTTPS client, not a STARTTLS one) -- flagged here rather than
//! silently assumed, same honesty standard as every other not-yet-tested
//! edge in this project.
//!
//! **Not yet covered**: `gnutls_record_send2`/`gnutls_record_send_range`/
//! `gnutls_record_send_file`/`gnutls_record_recv_seq`/
//! `gnutls_record_recv_packet`/the early-data pair -- all confirmed
//! exported by the real DLL but not hooked here, same shape of
//! not-yet-built edge case `SSL_write_ex2` was for OpenSSL before a real
//! caller needing it was found. Revisit if a real target app turns out
//! to use one. No static (byte-signature) fallback exists yet either --
//! unlike `mbedtls.rs`/`wolfssl.rs`, GnuTLS already has a confirmed
//! real-world dynamically-linked target, so that gap wasn't needed to
//! close this stack's first pass.

use crate::hooks::capture_and_maybe_edit;
use retour::GenericDetour;
use shared::{Direction, Source};
use std::sync::OnceLock;

/// The only DLL name confirmed via a real build (MSYS2's own
/// `mingw-w64-x86_64-gnutls` package, current as of this writing) --
/// GnuTLS's own SONAME/library-version number has stayed at 30 since
/// the 3.4 release (circa 2015) and has not moved since, unlike
/// OpenSSL's own repeated major-version DLL-name churn (see
/// `openssl.rs`'s own `CANDIDATE_MODULES` doc comment). `libgnutls-28.dll`
/// is listed defensively for pre-3.4 releases but has NOT been tested
/// against a real build -- kept for the same "fails open, costs nothing
/// to try" reasoning `openssl.rs` uses for its own legacy names.
const CANDIDATE_MODULES: &[&str] = &["libgnutls-30.dll", "libgnutls-28.dll"];

type GnutlsRecordSendFn = unsafe extern "system" fn(*mut core::ffi::c_void, *const u8, usize) -> isize;
type GnutlsRecordRecvFn = unsafe extern "system" fn(*mut core::ffi::c_void, *mut u8, usize) -> isize;
type GnutlsHandshakeFn = unsafe extern "system" fn(*mut core::ffi::c_void) -> i32;
type GnutlsTransportGetIntFn = unsafe extern "system" fn(*const core::ffi::c_void) -> i32;

static SEND_HOOK: OnceLock<GenericDetour<GnutlsRecordSendFn>> = OnceLock::new();
static RECV_HOOK: OnceLock<GenericDetour<GnutlsRecordRecvFn>> = OnceLock::new();
static HANDSHAKE_HOOK: OnceLock<GenericDetour<GnutlsHandshakeFn>> = OnceLock::new();
// Not a hook -- called directly, same role as `openssl.rs`'s `GET_FD_FN`.
static GET_FD_FN: OnceLock<Option<GnutlsTransportGetIntFn>> = OnceLock::new();
// Which `session` pointers have already had `resolve_and_alias_socket` run
// for them -- same first-call-wins gate `openssl.rs`'s own
// `RESOLVED_SSL_PTRS` uses, for the identical reason.
static RESOLVED_SESSION_PTRS: OnceLock<std::sync::Mutex<std::collections::HashSet<usize>>> = OnceLock::new();
// `session as usize` -> the real underlying socket's fd, for `cached_fd`.
static RESOLVED_FDS: OnceLock<std::sync::Mutex<std::collections::HashMap<usize, i32>>> = OnceLock::new();

/// The real, uninterposed `gnutls_transport_get_int(session)` -- the
/// underlying socket a `gnutls_session_t` is reading/writing over, as the
/// app itself set it via `gnutls_transport_set_int`/`_ptr` before the
/// handshake. `None` if no candidate module exports it.
fn get_fd(session: *mut core::ffi::c_void) -> Option<i32> {
    let f = *GET_FD_FN.get_or_init(|| {
        for module in CANDIDATE_MODULES {
            if let Some(ptr) = crate::hooks::resolve_export(module, "gnutls_transport_get_int") {
                return Some(unsafe { std::mem::transmute_copy(&ptr) });
            }
        }
        None
    });
    let f = f?;
    let fd = unsafe { f(session) };
    (fd >= 0).then_some(fd)
}

/// Same role as `openssl.rs`'s own function of the same name: runs once
/// per `session` pointer, resolves the real underlying socket, marks it
/// TLS-wrapped, and aliases this session's connection identity onto that
/// socket's existing one (the STARTTLS fix, if the socket already has
/// tracked plaintext history).
fn resolve_and_alias_socket(session: *mut core::ffi::c_void) {
    let resolved = RESOLVED_SESSION_PTRS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    if !resolved.lock().unwrap().insert(session as usize) {
        return; // already resolved for this session pointer
    }
    if let Some(fd) = get_fd(session) {
        let socket = fd as usize;
        crate::hooks::mark_tls_wrapped_socket(socket);
        crate::connections().alias(session as usize, socket);
        RESOLVED_FDS
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
            .lock()
            .unwrap()
            .insert(session as usize, fd);
    }
}

/// The real underlying socket `resolve_and_alias_socket` already resolved
/// for `session`, if any.
fn cached_fd(session: *mut core::ffi::c_void) -> Option<i32> {
    RESOLVED_FDS.get()?.lock().unwrap().get(&(session as usize)).copied()
}

unsafe extern "system" fn hooked_gnutls_record_send(session: *mut core::ffi::c_void, data: *const u8, sizeofdata: usize) -> isize {
    resolve_and_alias_socket(session);
    if !data.is_null() && sizeofdata > 0 {
        let original = std::slice::from_raw_parts(data, sizeofdata).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(session as usize);
        if let Some(fd) = cached_fd(session) {
            crate::hooks::resolve_and_cache_addr(connection_seq, windows::Win32::Networking::WinSock::SOCKET(fd as usize));
        }
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ClientToServer, Source::GnuTls, original, order_guard,
        ) {
            // Same "loop the real call from our own owned buffer until
            // every edited byte is out, then report the ORIGINAL
            // sizeofdata back" pattern as openssl.rs's/mbedtls.rs's own
            // write hooks -- gnutls_record_send is GnuTLS's public,
            // documented write entry point, same category of boundary.
            let mut total_sent = 0usize;
            while total_sent < edited.len() {
                let n = crate::hooks::wait_for_hook(&SEND_HOOK).call(
                    session,
                    edited.as_ptr().add(total_sent),
                    edited.len() - total_sent,
                );
                if n <= 0 {
                    return n;
                }
                total_sent += n as usize;
            }
            return sizeofdata as isize;
        }
    }
    crate::hooks::wait_for_hook(&SEND_HOOK).call(session, data, sizeofdata)
}

unsafe extern "system" fn hooked_gnutls_record_recv(session: *mut core::ffi::c_void, data: *mut u8, sizeofdata: usize) -> isize {
    resolve_and_alias_socket(session);
    let n = crate::hooks::wait_for_hook(&RECV_HOOK).call(session, data, sizeofdata);
    if n > 0 {
        let original = std::slice::from_raw_parts(data as *const u8, n as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(session as usize);
        if let Some(fd) = cached_fd(session) {
            crate::hooks::resolve_and_cache_addr(connection_seq, windows::Win32::Networking::WinSock::SOCKET(fd as usize));
        }
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ServerToClient, Source::GnuTls, original, order_guard,
        ) {
            // Bounded by the caller's own requested `sizeofdata` (its
            // real buffer capacity), same role openssl.rs's `num`/
            // mbedtls.rs's `len` play for their own read hooks.
            let written = edited.len().min(sizeofdata);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), data, written);
            if edited.len() > sizeofdata {
                crate::hooks::report_diagnostic(
                    "gnutls gnutls_record_recv: edit exceeds caller's requested length, truncating".to_string(),
                );
            }
            if edited.len() != n as usize {
                crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ServerToClient, Source::GnuTls, edited[..written].to_vec());
            }
            return written as isize;
        }
    }
    n
}

unsafe extern "system" fn hooked_gnutls_handshake(session: *mut core::ffi::c_void) -> i32 {
    resolve_and_alias_socket(session);
    crate::hooks::wait_for_hook(&HANDSHAKE_HOOK).call(session)
}

pub fn install() {
    install_first_available::<GnutlsRecordSendFn>("gnutls_record_send", hooked_gnutls_record_send, &SEND_HOOK);
    install_first_available::<GnutlsRecordRecvFn>("gnutls_record_recv", hooked_gnutls_record_recv, &RECV_HOOK);
    install_first_available::<GnutlsHandshakeFn>("gnutls_handshake", hooked_gnutls_handshake, &HANDSHAKE_HOOK);
}

pub fn uninstall() {
    if let Some(hook) = SEND_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = RECV_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = HANDSHAKE_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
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
    // Cheap, zero-RE check before giving up -- same reasoning as
    // `openssl.rs`'s own fallback: a statically-linked build could still
    // re-export this by name from its own main module's PE export table.
    // Not confirmed against any real GnuTLS app yet, but costs nothing to
    // try.
    if let Some(target_ptr) = crate::hooks::resolve_export_in_main_module(export) {
        let target: F = unsafe { std::mem::transmute_copy(&target_ptr) };
        install_at(export, "main module", target, detour, slot);
        return;
    }
    crate::hooks::report_diagnostic(format!(
        "{export}: none of the known GnuTLS DLL names (or the main module) export this in this process, skipping"
    ));
}
