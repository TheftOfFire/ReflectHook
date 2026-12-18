//! Hooks BoringSSL's public `SSL_read`/`SSL_write` API directly inside
//! `libcef.dll` — the Chromium Embedded Framework's own BoringSSL build,
//! loaded as a separate, consistently-named DLL regardless of what the
//! embedding app calls its own executable (`cefclient.exe`, `steam.exe`,
//! whatever). This is a genuinely simpler target than Electron's own
//! `electron_aead.rs`: Electron bakes everything into one rebrandable
//! main executable with no fixed module name, needing an RVA-table
//! lookup keyed by build label alone; CEF always loads `libcef.dll` as
//! a fixed-name module, found via `staticssl::find_module_by_prefix`
//! (the same lookup `uwebsockets.rs`'s own separately-named addon DLL
//! needed) instead of `GetModuleHandleA(NULL)`.
//!
//! Reuses `Source::BoringSsl` (not a new `Cef` variant) -- same
//! established convention as `uwebsockets.rs` reusing it for ITS own,
//! separate BoringSSL build: `Source` tags the TLS *implementation*,
//! not the embedding framework.
//!
//! Confirmed live 2026-12-06 via `tools/pdbdump` against CEF's own
//! self-published `release_symbols` package (`cef-builds.spotifycdn.com`
//! -- CEF is BSD-3-licensed, no EULA concern, same as Chromium itself):
//! `SSL_write`/`SSL_read`/`SSL_free`'s RVAs for CEF 158.0.7
//! (`+g8900448+chromium-158.0.8127.108`) are byte-for-byte IDENTICAL in
//! their prologues to Electron's own already-documented signatures
//! (`41 57 41 56 41 54` / `41 57 41 56 41 55 41 54` / `56 48 83 ec 20 48
//! 85 c9`) found independently months earlier on a completely different
//! Chromium version -- strong evidence these specific BoringSSL
//! functions compile identically across embedding contexts, not just a
//! coincidence for this one build.
//!
//! Live target process: the real network/TLS work happens in CEF's
//! `--type=utility --utility-sub-type=network.mojom.NetworkService`
//! child process (confirmed via a real `cefclient.exe` launch, same
//! multi-process Chromium architecture Electron already has) -- picked
//! up automatically by the existing `process.rs` `CreateProcess` hook
//! + engine-side injection, no new child-process-targeting code needed.
//!
//! Known coverage gap, same as `electron_aead.rs`: TLS-over-TCP only.
//! CEF's own QUIC/HTTP-3 path (if used) would need `quic_aead.rs`-style
//! coverage instead, not attempted here.

use crate::hooks::capture_and_maybe_edit;
use crate::staticssl::{safe_read, ReadProcessMemoryFn, RtlLookupFunctionEntryFn};
use retour::GenericDetour;
use shared::{Direction, Source};
use std::ffi::c_void;
use std::sync::OnceLock;

/// `int SSL_read(SSL *ssl, void *buf, int num)` -- confirmed via the
/// real PDB symbol `SSL_read`, unmangled (C linkage).
type SslReadFn = unsafe extern "system" fn(ssl: *mut c_void, buf: *mut c_void, num: i32) -> i32;

/// `int SSL_write(SSL *ssl, const void *buf, int num)` -- confirmed via
/// the real PDB symbol `SSL_write`, unmangled (C linkage).
type SslWriteFn = unsafe extern "system" fn(ssl: *mut c_void, buf: *const c_void, num: i32) -> i32;

/// `void SSL_free(SSL *ssl)` -- confirmed via the real PDB symbol
/// `SSL_free`, unmangled (C linkage). Same role as `electron_aead.rs`'s
/// own: lets `ConnectionTracker::forget` run for a BoringSSL `SSL*`
/// here, avoiding `connection_seq` reuse after heap address recycling.
type SslFreeFn = unsafe extern "system" fn(ssl: *mut c_void);

#[derive(serde::Deserialize)]
struct KnownBuild {
    label: String,
    #[serde(with = "crate::signatures::hex_usize")]
    ssl_write_rva: usize,
    #[serde(default, with = "crate::signatures::hex_usize_opt")]
    ssl_read_rva: Option<usize>,
    #[serde(default, with = "crate::signatures::hex_usize_opt")]
    ssl_free_rva: Option<usize>,
}

/// CEF 158.0.7+g8900448+chromium-158.0.8127.108 (Windows x64 release
/// build, 2026-12-03), derived via `tools/pdbdump` against CEF's own
/// self-published `release_symbols` package, all three RVAs confirmed
/// live by direct byte-read against the real `libcef.dll` on disk (not
/// assumed from the PDB alone) -- see this module's own doc for the
/// exact prologues. `install()` tries each entry in turn, same pattern
/// as `electron_aead.rs`'s `KNOWN_BUILDS`.
///
/// CEF 150.0.25+g326fdac+chromium-150.0.7871.290 added 2026-12-06 via
/// `tools/pdbdump/refresh_cef_build.py` -- a genuinely different,
/// meaningfully older Chromium line (150.x vs 158.x), confirming this
/// mechanical fetcher generalizes across versions rather than just
/// reproducing the one hand-derived result. All three RVAs land at
/// completely different addresses than 158.0.7's (not just a shifted
/// offset), auto-confirmed via the same `.pdata`/`RUNTIME_FUNCTION`
/// check, and live-verified against a real `cefclient.exe` built from
/// this exact version.
static KNOWN_BUILDS: std::sync::LazyLock<Vec<KnownBuild>> = std::sync::LazyLock::new(|| {
    crate::signatures::load("cef", include_str!("../../../signatures/cef.json"))
});

static SSL_READ_HOOK: OnceLock<GenericDetour<SslReadFn>> = OnceLock::new();
static SSL_WRITE_HOOK: OnceLock<GenericDetour<SslWriteFn>> = OnceLock::new();
static SSL_FREE_HOOK: OnceLock<GenericDetour<SslFreeFn>> = OnceLock::new();
/// Which `ssl` pointers have already had `maybe_mark_tls_wrapped` run for
/// them -- see that function's own doc for why this is a deliberately
/// ONCE-per-connection, not every-call, attempt.
static RESOLVED_SSL_PTRS: OnceLock<std::sync::Mutex<std::collections::HashSet<usize>>> = OnceLock::new();

/// Fix for the `PlainSocket` duplicate-capture noise this module shares
/// with `electron_aead.rs` (neither marks its underlying socket as
/// TLS-wrapped, unlike every stack with a real `SSL_get_fd`-style API)
/// -- deliberately scoped to `cef.rs` only, not also applied to
/// `electron_aead.rs` yet.
///
/// `rustls.rs`/`go_tls.rs`/`quic_go.rs` are in the identical structural
/// position (no fd API, `thread_last_socket()` is the only identity
/// signal available) and deliberately never call `mark_tls_wrapped_socket`
/// -- a real, not hypothetical, risk going in: Chromium's own heavily
/// async, multi-threaded networking (mojo task scheduling, a separate IO
/// thread) could plausibly call the real socket send/recv on a DIFFERENT
/// thread than this hook, unlike the simpler synchronous wrapper
/// libraries `thread_last_socket()` was actually validated against --
/// and `mark_tls_wrapped_socket` has no unmark/expiry, so a single wrong
/// call would permanently hide some OTHER socket's legitimate
/// `PlainSocket` traffic.
///
/// Confirmed live 2026-12-06 against a real `cefclient.exe` loading
/// `https://www.wikipedia.org` (multiple simultaneous connections) and
/// repeated `example.com` reloads: a diagnostic-logged marked handle
/// (e.g. `0x5dc` for one real connection) never produced a `PlainSocket`
/// duplicate for the rest of that connection's life, while OTHER,
/// unrelated connections on the same process kept capturing normally
/// and undisturbed -- no evidence of the misattribution risk above
/// across several real page loads. Still only resolves once per `ssl`
/// pointer (the earliest, most-likely-correct moment, right after the
/// real `SSL_write`/`SSL_read` call) rather than on every call, bounding
/// the damage of a wrong guess to at most one socket per connection if
/// it ever does happen on some build/traffic pattern not yet tested.
fn maybe_mark_tls_wrapped(ssl: *mut c_void) {
    let resolved = RESOLVED_SSL_PTRS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    if !resolved.lock().unwrap().insert(ssl as usize) {
        return; // already attempted for this ssl pointer
    }
    if let Some(socket) = crate::hooks::thread_last_socket() {
        crate::hooks::report_diagnostic(format!(
            "cef: marking socket handle=0x{:x} as TLS-wrapped for ssl=0x{:x}", socket.0, ssl as usize
        ));
        crate::hooks::mark_tls_wrapped_socket(socket.0 as usize);
    } else {
        crate::hooks::report_diagnostic(format!(
            "cef: thread_last_socket() was None when resolving ssl=0x{:x} -- nothing to mark", ssl as usize
        ));
    }
}

unsafe extern "system" fn hooked_ssl_free(ssl: *mut c_void) {
    crate::hooks::report_connection_closed(ssl as usize);
    crate::hooks::wait_for_hook(&SSL_FREE_HOOK).call(ssl)
}

/// Decrypt direction (ciphertext -> plaintext, server to client) --
/// identical shape to `electron_aead.rs::hooked_ssl_read`, see its own
/// doc comment for the growing-edit/report-protocol reasoning.
unsafe extern "system" fn hooked_ssl_read(ssl: *mut c_void, buf: *mut c_void, num: i32) -> i32 {
    let ret = crate::hooks::wait_for_hook(&SSL_READ_HOOK).call(ssl, buf, num);
    // After the real call, not before -- if the real `SSL_read` itself
    // synchronously triggers the underlying socket recv (Chromium's own
    // BIO read callback), `thread_last_socket()` reflects that fresh,
    // directly-relevant op; calling this before would only see whatever
    // this thread happened to touch before THIS read, unrelated to it.
    maybe_mark_tls_wrapped(ssl);
    if ret > 0 && !buf.is_null() {
        let original_len = ret as usize;
        let original = std::slice::from_raw_parts(buf as *const u8, original_len).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ServerToClient, Source::BoringSsl, original, order_guard,
        ) {
            let written = edited.len().min(num as usize);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), buf as *mut u8, written);
            if edited.len() > original_len {
                crate::hooks::report_edit_outcome(
                    connection_seq,
                    chunk_seq,
                    Direction::ServerToClient,
                    Source::BoringSsl,
                    edited[..written].to_vec(),
                );
            }
            return written as i32;
        }
    }
    ret
}

/// Encrypt direction (plaintext -> ciphertext, client to server) --
/// identical shape to `electron_aead.rs::hooked_ssl_write`, see its own
/// doc comment for the return-value-contract reasoning (the real
/// Electron crash this avoided applies identically here, same function).
unsafe extern "system" fn hooked_ssl_write(ssl: *mut c_void, buf: *const c_void, num: i32) -> i32 {
    if !buf.is_null() && num > 0 {
        let original = std::slice::from_raw_parts(buf as *const u8, num as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ClientToServer, Source::BoringSsl, original, order_guard,
        ) {
            if edited.len() > num as usize {
                crate::hooks::report_edit_outcome(
                    connection_seq, chunk_seq, Direction::ClientToServer, Source::BoringSsl, edited.clone(),
                );
            }
            let edited_len = edited.len().min(i32::MAX as usize) as i32;
            let real_ret = crate::hooks::wait_for_hook(&SSL_WRITE_HOOK).call(ssl, edited.as_ptr() as *const c_void, edited_len);
            maybe_mark_tls_wrapped(ssl); // after the real call -- see its own doc comment
            if real_ret == edited_len {
                return num;
            }
            return real_ret;
        }
    }
    let ret = crate::hooks::wait_for_hook(&SSL_WRITE_HOOK).call(ssl, buf, num);
    maybe_mark_tls_wrapped(ssl);
    ret
}

pub fn install() {
    let Some(base) = crate::staticssl::find_module_by_prefix("libcef") else {
        return; // not a CEF-based process -- expected for every other injected target
    };

    let Some(read_fn_ptr) = crate::hooks::resolve_export("kernel32.dll", "ReadProcessMemory") else {
        return;
    };
    let Some(lookup_fn_ptr) = crate::hooks::resolve_export("ntdll.dll", "RtlLookupFunctionEntry") else {
        return;
    };
    let read_fn: ReadProcessMemoryFn = unsafe { std::mem::transmute(read_fn_ptr) };
    let lookup_fn: RtlLookupFunctionEntryFn = unsafe { std::mem::transmute(lookup_fn_ptr) };

    for build in KNOWN_BUILDS.iter() {
        let write_addr = base + build.ssl_write_rva;
        if !validated(read_fn, lookup_fn, write_addr, &[0x41, 0x57, 0x41, 0x56, 0x41, 0x54]) {
            crate::hooks::report_diagnostic(format!(
                "cef: libcef.dll found, but build '{}' did not validate -- a different CEF version", &build.label
            ));
            continue;
        }
        let write_fn: SslWriteFn = unsafe { std::mem::transmute(write_addr as *const c_void) };
        install_at(write_fn, hooked_ssl_write, &SSL_WRITE_HOOK, "SSL_write", &build.label);

        if let Some(ssl_read_rva) = build.ssl_read_rva {
            let ssl_read_addr = base + ssl_read_rva;
            if validated(read_fn, lookup_fn, ssl_read_addr, &[0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54]) {
                let ssl_read_fn: SslReadFn = unsafe { std::mem::transmute(ssl_read_addr as *const c_void) };
                install_at(ssl_read_fn, hooked_ssl_read, &SSL_READ_HOOK, "SSL_read", &build.label);
            } else {
                crate::hooks::report_diagnostic(format!(
                    "cef: SSL_read candidate for build '{}' did not validate -- response capture won't work", &build.label
                ));
            }
        }
        if let Some(ssl_free_rva) = build.ssl_free_rva {
            let ssl_free_addr = base + ssl_free_rva;
            if validated(read_fn, lookup_fn, ssl_free_addr, &[0x56, 0x48, 0x83, 0xec, 0x20, 0x48, 0x85, 0xc9]) {
                let ssl_free_fn: SslFreeFn = unsafe { std::mem::transmute(ssl_free_addr as *const c_void) };
                install_at(ssl_free_fn, hooked_ssl_free, &SSL_FREE_HOOK, "SSL_free", &build.label);
            } else {
                crate::hooks::report_diagnostic(format!(
                    "cef: SSL_free candidate for build '{}' did not validate -- connection_seq reuse won't be cleaned up",
                    &build.label
                ));
            }
        }
        return;
    }
}

/// Same double-check as `electron_aead.rs::validated` -- `RtlLookupFunctionEntry`
/// agreeing a function genuinely starts there, plus a direct byte match
/// against a prefix confirmed from this exact build's real `libcef.dll`.
fn validated(read_fn: ReadProcessMemoryFn, lookup_fn: RtlLookupFunctionEntryFn, addr: usize, expected_prefix: &[u8]) -> bool {
    let mut image_base_out: u64 = 0;
    let entry = unsafe { lookup_fn(addr as u64, &mut image_base_out, std::ptr::null_mut()) };
    if entry.is_null() {
        return false;
    }
    let Some(bytes) = (unsafe { safe_read(read_fn, addr, expected_prefix.len()) }) else {
        return false;
    };
    bytes == expected_prefix
}

fn install_at<F>(target: F, detour: F, slot: &OnceLock<GenericDetour<F>>, export_label: &str, build_label: &str)
where
    F: retour::Function + Copy,
{
    match unsafe { GenericDetour::<F>::new(target, detour) } {
        Ok(hook) => {
            if let Err(e) = unsafe { hook.enable() } {
                crate::hooks::report_diagnostic(format!(
                    "cef: failed to enable hook for {export_label} (build {build_label}): {e}"
                ));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!(
                "cef: hook installed and enabled: {export_label} (build {build_label})"
            ));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!(
                "cef: failed to create detour for {export_label} (build {build_label}): {e}"
            ));
        }
    }
}

pub fn uninstall() {
    if let Some(hook) = SSL_READ_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = SSL_WRITE_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = SSL_FREE_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
}

/// The signature table now lives in `signatures/cef.json`: this fails
/// the build if that file stops parsing (the loader would otherwise
/// quietly yield an empty table) or loses a known entry.
#[cfg(test)]
mod signature_data_tests {
    #[allow(unused_imports)]
    use super::*;

    #[test]
    fn known_signatures_load_from_json() {
    // at least: the signature pipeline appends new entries, so never pin the exact count
    assert!(KNOWN_BUILDS.len() >= 2);
    let b = &KNOWN_BUILDS[0];
    assert!(b.label.starts_with("libcef.dll-158.0.7"));
    assert_eq!((b.ssl_write_rva, b.ssl_read_rva, b.ssl_free_rva), (0x1f6b610, Some(0x4d56ce0), Some(0x1f6abb0)));
    }
}
