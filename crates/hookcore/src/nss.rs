//! Hooks Mozilla NSS (Network Security Services) via its public NSPR
//! (Netscape Portable Runtime) I/O API -- used by Firefox (and
//! historically Thunderbird) for all its TLS. Unlike every other
//! from-scratch TLS stack this project hooks (rustls, Go's `crypto/tls`,
//! quic-go), NSS needed no byte-signature RE at all: `nss3.dll` is a
//! normal, fully-exported DLL, same category as `openssl.rs`'s own
//! targets.
//!
//! **The API shape is genuinely different from every OpenSSL-style
//! target**: NSS has no `SSL_read`/`SSL_write` of its own. An app wraps
//! an already-connected raw socket's `PRFileDesc*` via
//! `SSL_ImportFD(model, fd)` (confirmed live: returns the SAME pointer,
//! modified in place -- NSPR's standard "splice a new layer into an
//! existing fd" pattern, not a fresh allocation) and from then on just
//! calls NSPR's own generic `PR_Read`/`PR_Write` on that fd. Those two
//! functions are used for EVERYTHING in an NSPR-based app (file I/O,
//! IPC pipes, unrelated plain sockets), not just TLS -- confirmed live
//! against real Firefox traffic: alongside genuine HTTPS plaintext,
//! they also carry local session-store writes, telemetry JSON, prefs
//! file I/O, and an internal 1-byte IPC heartbeat. Hooking them safely
//! means tracking exactly which `PRFileDesc*` values `SSL_ImportFD` has
//! handed back (`KNOWN_SSL_FDS`) and only treating THOSE calls as a TLS
//! plaintext boundary -- confirmed live: the real HTTP/2 connection
//! preface (`"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`) appeared in `PR_Write`
//! on exactly the fd `SSL_ImportFD` returned, nothing else.
//!
//! **Socket resolution is the cleanest in this entire project**: NSPR
//! exports `PR_FileDesc2NativeHandle(fd)`, which walks the layer stack
//! down to the real OS handle directly -- confirmed live:
//! `PR_FileDesc2NativeHandle` on the `SSL_ImportFD` result returned a
//! value that the VERY NEXT `connect()` call used as its own `SOCKET`
//! argument, byte for byte. No `SSL_get_fd`-style export needed (NSS
//! doesn't have one), and no `hooks::thread_last_socket()` workaround
//! needed either (unlike `libcurl.rs`'s identical problem) -- this
//! resolves the real socket deterministically, at `SSL_ImportFD` time,
//! before any data even flows, with zero bootstrap gap.
//!
//! **Process model**: confirmed live against a real Firefox 161 install
//! that `nss3.dll` loads and does its actual networking in the main
//! (parent) process when no dedicated Socket Process role is active (no
//! `-contentproc ... socket` child was observed) -- unlike Electron,
//! there's no separate network-process hop to chase here, at
//! least not in this configuration.
//!
//! **Growth is expected safe on both directions** (plain TCP-carried
//! TLS, same shape as `openssl.rs`'s own targets) -- not yet live-tested
//! with an actual edit as of this module's initial build, only capture
//! has been confirmed. `PR_Write`/`PR_Read` are NSS's PUBLIC, documented
//! API surface (unlike `libcurl.rs`'s internal `ssl3_write_bytes`, which
//! turned out fine too but took real investigation to be sure) -- same
//! category of entry point as OpenSSL's own public `SSL_write`, which
//! this project's loop-until-fully-sent pattern already handles
//! correctly elsewhere.

use crate::hooks::capture_and_maybe_edit;
use retour::GenericDetour;
use shared::{Direction, Source};
use std::sync::{Mutex, OnceLock};

/// `nss3.dll` is Mozilla's standard name for this library on every
/// platform that ships one at all (Firefox, Thunderbird) -- unlike
/// OpenSSL's many build-specific DLL names, there's only ever this one.
const CANDIDATE_MODULES: &[&str] = &["nss3.dll"];

type SslImportFdFn = unsafe extern "system" fn(*mut core::ffi::c_void, *mut core::ffi::c_void) -> *mut core::ffi::c_void;
type PrReadFn = unsafe extern "system" fn(*mut core::ffi::c_void, *mut u8, i32) -> i32;
type PrWriteFn = unsafe extern "system" fn(*mut core::ffi::c_void, *const u8, i32) -> i32;
/// `PROsfd PR_FileDesc2NativeHandle(PRFileDesc *fd)` -- not a hook, called
/// directly, same role `openssl.rs`'s `SSL_get_fd` plays there.
type PrFileDesc2NativeHandleFn = unsafe extern "system" fn(*mut core::ffi::c_void) -> isize;

static IMPORT_FD_HOOK: OnceLock<GenericDetour<SslImportFdFn>> = OnceLock::new();
static READ_HOOK: OnceLock<GenericDetour<PrReadFn>> = OnceLock::new();
static WRITE_HOOK: OnceLock<GenericDetour<PrWriteFn>> = OnceLock::new();
static NATIVE_HANDLE_FN: OnceLock<Option<PrFileDesc2NativeHandleFn>> = OnceLock::new();

/// Which `PRFileDesc*` values `SSL_ImportFD` has handed back -- the ONLY
/// fds `hooked_pr_read`/`hooked_pr_write` treat as a TLS plaintext
/// boundary. Everything else `PR_Read`/`PR_Write` sees (file I/O, IPC,
/// unrelated plain sockets) passes through completely untouched. See
/// this file's own module doc for why this gate is load-bearing, not
/// just an optimization.
static KNOWN_SSL_FDS: OnceLock<Mutex<std::collections::HashSet<usize>>> = OnceLock::new();

fn mark_known_ssl_fd(fd: usize) {
    KNOWN_SSL_FDS
        .get_or_init(|| Mutex::new(std::collections::HashSet::new()))
        .lock()
        .unwrap()
        .insert(fd);
}

fn is_known_ssl_fd(fd: usize) -> bool {
    KNOWN_SSL_FDS
        .get_or_init(|| Mutex::new(std::collections::HashSet::new()))
        .lock()
        .unwrap()
        .contains(&fd)
}

fn native_handle_fn() -> Option<PrFileDesc2NativeHandleFn> {
    *NATIVE_HANDLE_FN.get_or_init(|| {
        for module in CANDIDATE_MODULES {
            if let Some(ptr) = crate::hooks::resolve_export(module, "PR_FileDesc2NativeHandle") {
                return Some(unsafe { std::mem::transmute_copy(&ptr) });
            }
        }
        None
    })
}

unsafe extern "system" fn hooked_ssl_import_fd(model: *mut core::ffi::c_void, fd: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
    let ret = crate::hooks::wait_for_hook(&IMPORT_FD_HOOK).call(model, fd);
    if !ret.is_null() {
        mark_known_ssl_fd(ret as usize);
        if let Some(native) = native_handle_fn() {
            let handle = native(ret);
            // `PROsfd` is a signed, platform-sized integer; a real socket
            // is always non-negative on Windows (`SOCKET` is unsigned,
            // but NSPR surfaces failure as -1, same convention as the
            // POSIX fd it's modeled on).
            if handle >= 0 {
                let socket = handle as usize;
                crate::hooks::mark_tls_wrapped_socket(socket);
                crate::connections().alias(ret as usize, socket);
            }
        }
    }
    ret
}

/// `PRInt32 PR_Write(PRFileDesc *fd, const void *buf, PRInt32 amount)` --
/// only acts when `fd` is a known SSL-wrapped one; every other call
/// (file I/O, IPC, a plain non-TLS socket) passes straight through.
unsafe extern "system" fn hooked_pr_write(fd: *mut core::ffi::c_void, buf: *const u8, amount: i32) -> i32 {
    if is_known_ssl_fd(fd as usize) && !buf.is_null() && amount > 0 {
        let original = std::slice::from_raw_parts(buf, amount as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(fd as usize);
        if let Some(edited) =
            capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::Nss, original, order_guard)
        {
            // Same "loop the real call from our own owned buffer until
            // every edited byte is out" pattern as `openssl.rs`'s
            // `hooked_ssl_write` -- `PR_Write` is NSS's public,
            // documented write entry point, same category as OpenSSL's
            // own `SSL_write`.
            let mut total_sent = 0usize;
            while total_sent < edited.len() {
                let n = crate::hooks::wait_for_hook(&WRITE_HOOK).call(
                    fd,
                    edited.as_ptr().add(total_sent),
                    (edited.len() - total_sent) as i32,
                );
                if n <= 0 {
                    return n;
                }
                total_sent += n as usize;
            }
            return amount;
        }
    }
    crate::hooks::wait_for_hook(&WRITE_HOOK).call(fd, buf, amount)
}

/// `PRInt32 PR_Read(PRFileDesc *fd, void *buf, PRInt32 amount)`.
unsafe extern "system" fn hooked_pr_read(fd: *mut core::ffi::c_void, buf: *mut u8, amount: i32) -> i32 {
    let n = crate::hooks::wait_for_hook(&READ_HOOK).call(fd, buf, amount);
    if is_known_ssl_fd(fd as usize) && n > 0 {
        let original = std::slice::from_raw_parts(buf as *const u8, n as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(fd as usize);
        if let Some(edited) =
            capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::Nss, original, order_guard)
        {
            // Bounded by the caller's own requested `amount` (its real
            // buffer capacity), same role `openssl.rs`'s `num` plays for
            // `SSL_read`.
            let written = edited.len().min(amount as usize);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), buf, written);
            if edited.len() > amount as usize {
                crate::hooks::report_diagnostic(
                    "nss PR_Read: edit exceeds caller's requested amount, truncating".to_string(),
                );
            }
            if edited.len() != n as usize {
                crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ServerToClient, Source::Nss, edited[..written].to_vec());
            }
            return written as i32;
        }
    }
    n
}

fn install_at<F>(export: &str, source_label: &str, target: F, detour: F, slot: &OnceLock<GenericDetour<F>>)
where
    F: retour::Function + Copy,
{
    match unsafe { GenericDetour::<F>::new(target, detour) } {
        Ok(hook) => {
            if let Err(e) = unsafe { hook.enable() } {
                crate::hooks::report_diagnostic(format!("failed to enable hook for {export} (via {source_label}): {e}"));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!("hook installed and enabled: {export} (via {source_label})"));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!("failed to create detour for {export} (via {source_label}): {e}"));
        }
    }
}

fn install_one<F>(export: &str, detour: F, slot: &OnceLock<GenericDetour<F>>)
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
    crate::hooks::report_diagnostic(format!("nss: no loaded module exported {export}, skipping"));
}

pub fn install() {
    install_one::<SslImportFdFn>("SSL_ImportFD", hooked_ssl_import_fd, &IMPORT_FD_HOOK);
    install_one::<PrWriteFn>("PR_Write", hooked_pr_write, &WRITE_HOOK);
    install_one::<PrReadFn>("PR_Read", hooked_pr_read, &READ_HOOK);
}

pub fn uninstall() {
    if let Some(hook) = IMPORT_FD_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = WRITE_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = READ_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
}
