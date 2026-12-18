//! Hooks BoringSSL's public `SSL_read`/`SSL_write` API directly inside
//! `electron.exe` (or a same-build rebrand of it — see `install`'s doc
//! comment on module detection) — the real TLS record boundary for an
//! Electron app's `NetworkService` utility process. Replaces
//! `chromium_aesgcm.rs`'s raw AES-GCM block hook for this traffic, found
//! 2026-10-30: hook the public `SSL_read`, not an internal record-layer
//! function — a much simpler, more stable boundary than chasing
//! Chromium's internal record-layer structs.
//!
//! **Why this replaces `chromium_aesgcm.rs`**: that hook works and is
//! real, but hooks one layer too low — BoringSSL's raw AES-GCM block
//! cipher routine, called once per ~16-byte block rather than once per
//! logical read/write. A typical HTTP response means tens of thousands
//! of hook calls, which made `capture_and_maybe_edit`'s normal
//! blocking-round-trip protocol impractical (`report_only`, view-only,
//! no editing — see that module's own docs). `SSL_read`/`SSL_write` sit
//! at the natural logical boundary instead: one call per buffer the
//! caller actually asked to send/receive, the same granularity
//! `openssl.rs`'s hooks already use for non-Chromium OpenSSL consumers.
//!
//! **Why no record-type filtering is needed**: both `SSL_read` and
//! `SSL_write` are the public application-data read/write API —
//! BoringSSL's own handshake traffic never flows through either one, so
//! by construction anything that reaches these hooks is already real
//! application data. No `SSL3_RT_APPLICATION_DATA` check, no internal
//! `Span`/record-type structs needed.
//!
//! Safety: never trust a hardcoded RVA blind. Every candidate is
//! confirmed via `RtlLookupFunctionEntry` *and* a direct byte check
//! against that function's own real prologue, read directly from the
//! build's `electron.exe` on disk (`tools/pdbdump`) before a detour is
//! ever installed — `SSL_read` starts `push r15; push r14; push r13;
//! push r12` (`41 57 41 56 41 55 41 54`), `SSL_write` starts `push r15;
//! push r14; push r12` (`41 57 41 56 41 54` — note no `r13` push, unlike
//! `SSL_read`, a real and useful distinguishing detail, not an
//! oversight), `SSL_free` starts `push rsi; sub rsp,0x20; test rcx,rcx`
//! (`56 48 83 ec 20 48 85 c9`). A stale RVA from a version mismatch is
//! expected to fail the check and be skipped with a diagnostic, not
//! hooked blind.
//!
//! Known limitation: `SSL_read`'s `buf`/`num` are the caller's real
//! buffer and its true capacity, giving real growing-edit headroom.
//! `SSL_write`'s `buf`/`num` are the *caller's own plaintext* (not a
//! caller-owned output buffer) — editing just means sealing a longer or
//! shorter plaintext than the caller passed in, with no buffer-capacity
//! constraint on this side at all (BoringSSL allocates its own ciphertext
//! buffer internally); the only bound is `SSL_write`'s own `int num`
//! parameter width.
//!
//! Known gap, not yet closed: only one exact build's RVAs are known so
//! far (vanilla Electron 44.9.3, verified via `tools/pdbdump`'s GUID
//! self-check against the npm `electron` package's own binary — **not**
//! tested against any specific third-party app's bundled build, several
//! of which are known to ship patched forks under the same reported
//! version string; see the GUID-mismatch finding against Discord 1.0.9266
//! that prompted building `crates/testapps/electron-test` in the first
//! place). A new Electron version, or confirming a specific real app's
//! build, means re-running `tools/pdbdump`'s pipeline against that exact
//! `electron.exe` and adding its RVAs to `KNOWN_BUILDS` below.
//!
//! Known coverage gap: this hook only sees TLS-over-TCP traffic.
//! Chromium's QUIC/HTTP-3 path uses a separate BoringSSL packet-
//! protection API entirely, never routing through `SSL_read`/`SSL_write`
//! — see `quic_aead.rs` for that coverage instead.
//!
//! `PlainSocket`-duplicate-capture fix (`maybe_mark_tls_wrapped`) added
//! 2026-12-06, ported from `cef.rs` after being tried and confirmed safe
//! there first — see that function's own doc comment for the full risk
//! writeup (same Chromium multi-threaded-networking risk class, not a
//! different one).

use crate::hooks::capture_and_maybe_edit;
use crate::staticssl::{safe_read, ReadProcessMemoryFn, RtlLookupFunctionEntryFn};
use retour::GenericDetour;
use shared::{Direction, Source};
use std::ffi::c_void;
use std::sync::OnceLock;
use windows::core::PCSTR;
use windows::Win32::System::LibraryLoader::GetModuleHandleA;

/// `int SSL_read(SSL *ssl, void *buf, int num)` — confirmed via the real
/// PDB symbol `SSL_read`, unmangled (C linkage). Returns the number of
/// bytes actually placed in `buf` (<= `num`), or <=0 on error/close.
type SslReadFn = unsafe extern "system" fn(ssl: *mut c_void, buf: *mut c_void, num: i32) -> i32;

/// `int SSL_write(SSL *ssl, const void *buf, int num)` — confirmed via
/// the real PDB symbol `SSL_write`, unmangled (C linkage). Returns the
/// number of bytes BoringSSL accepted from `buf` (<= `num` on a short
/// write), or <=0 on error.
type SslWriteFn = unsafe extern "system" fn(ssl: *mut c_void, buf: *const c_void, num: i32) -> i32;

/// `void SSL_free(SSL *ssl)` — confirmed via the real PDB symbol
/// `SSL_free`, unmangled (C linkage). Hooking it is what lets
/// `ConnectionTracker::forget` ever get called for a BoringSSL `SSL*`
/// in this process — without it, connection_seq gets reused after heap
/// address recycling (see `ssl_free_rva`'s own doc below).
type SslFreeFn = unsafe extern "system" fn(ssl: *mut c_void);

#[derive(serde::Deserialize)]
struct KnownBuild {
    label: String,
    /// Required: the one RVA every build must validate before anything
    /// else here is trusted. Requests (`ClientToServer`) depend on this
    /// alone.
    #[serde(with = "crate::signatures::hex_usize")]
    ssl_write_rva: usize,
    /// `SSL_read`'s RVA for this build, if known — `None` for a build
    /// this was never (re-)derived for yet. Best-effort: a
    /// missing/unvalidated entry just means response capture doesn't
    /// work for that one build, not a reason to skip hooking requests.
    #[serde(default, with = "crate::signatures::hex_usize_opt")]
    ssl_read_rva: Option<usize>,
    /// `SSL_free`'s RVA for this build, if known — `None` for a build
    /// this was never (re-)derived for yet. Without it, connection_seq
    /// gets reused after heap address recycling.
    #[serde(default, with = "crate::signatures::hex_usize_opt")]
    ssl_free_rva: Option<usize>,
}

/// Vanilla Electron 44.9.3, derived via `tools/pdbdump` against the npm
/// `electron` package's own binary (GUID-verified to match the official
/// PDB exactly). `install()` tries each in turn and uses whichever one's
/// bytes actually validate against the real running binary, so adding a
/// new entry here never breaks support for an older build still running
/// elsewhere.
///
/// 43.8.13 and 45.5.0 added 2026-11-26 via `tools/pdbdump/
/// refresh_electron_build.py`, which fetches Electron's own self-
/// published GitHub-release PDB — all three RVAs for both builds
/// auto-confirmed by the script's generic structural prologue check
/// (does the byte sequence at each RVA look like a real register-saving
/// function entry of the expected shape). The script first reproduced
/// 44.9.3's own already-known-good RVAs exactly before being trusted on
/// these two new, previously-untested versions. Not yet live-confirmed
/// against a real running Electron app of either version — same
/// structural-match-is-not-proof-of-live-correctness caveat as every
/// other `sigtool`/pattern-derived entry in this project.
static KNOWN_BUILDS: std::sync::LazyLock<Vec<KnownBuild>> = std::sync::LazyLock::new(|| {
    crate::signatures::load("electron_aead", include_str!("../../../signatures/electron_aead.json"))
});

static SSL_READ_HOOK: OnceLock<GenericDetour<SslReadFn>> = OnceLock::new();
static SSL_WRITE_HOOK: OnceLock<GenericDetour<SslWriteFn>> = OnceLock::new();
static SSL_FREE_HOOK: OnceLock<GenericDetour<SslFreeFn>> = OnceLock::new();
/// Which `ssl` pointers have already had `maybe_mark_tls_wrapped` run for
/// them -- see that function's own doc for why this is a deliberately
/// ONCE-per-connection, not every-call, attempt.
static RESOLVED_SSL_PTRS: OnceLock<std::sync::Mutex<std::collections::HashSet<usize>>> = OnceLock::new();

/// Fix for the `PlainSocket` duplicate-capture noise this module shares
/// with `cef.rs` (neither marks its underlying socket as TLS-wrapped,
/// unlike every stack with a real `SSL_get_fd`-style API) -- ported here
/// 2026-12-06 after being tried and confirmed safe on CEF first (see
/// `cef.rs::maybe_mark_tls_wrapped`'s own doc for the full risk writeup).
///
/// Same risk class applies here, not a different one: Electron uses the
/// identical Chromium `NetworkService`/mojo multi-threaded networking
/// CEF does, so the same "real socket I/O on a different thread than
/// this hook" risk was already being taken on, just unverified for
/// Electron specifically until this port. Bounded the same way: resolves
/// once per `ssl` pointer, right after the real `SSL_write`/`SSL_read`
/// call, so a wrong guess can mis-attribute at most one socket per
/// connection, never an unrelated one later.
fn maybe_mark_tls_wrapped(ssl: *mut c_void) {
    let resolved = RESOLVED_SSL_PTRS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    if !resolved.lock().unwrap().insert(ssl as usize) {
        return; // already attempted for this ssl pointer
    }
    if let Some(socket) = crate::hooks::thread_last_socket() {
        crate::hooks::report_diagnostic(format!(
            "electron_aead: marking socket handle=0x{:x} as TLS-wrapped for ssl=0x{:x}", socket.0, ssl as usize
        ));
        crate::hooks::mark_tls_wrapped_socket(socket.0 as usize);
    } else {
        crate::hooks::report_diagnostic(format!(
            "electron_aead: thread_last_socket() was None when resolving ssl=0x{:x} -- nothing to mark", ssl as usize
        ));
    }
}

unsafe extern "system" fn hooked_ssl_free(ssl: *mut c_void) {
    crate::hooks::report_connection_closed(ssl as usize);
    crate::hooks::wait_for_hook(&SSL_FREE_HOOK).call(ssl)
}

/// Decrypt direction (ciphertext -> plaintext, server to client). The
/// real call always runs first — decryption happens in place, so
/// there's no sensible way to "edit before decrypting"; the plaintext
/// this produces is exactly what we want to capture/edit.
unsafe extern "system" fn hooked_ssl_read(ssl: *mut c_void, buf: *mut c_void, num: i32) -> i32 {
    let ret = crate::hooks::wait_for_hook(&SSL_READ_HOOK).call(ssl, buf, num);
    // After the real call, not before -- see `cef.rs`'s identical
    // placement rationale (the real `SSL_read` itself may synchronously
    // trigger the underlying socket recv).
    maybe_mark_tls_wrapped(ssl);
    if ret > 0 && !buf.is_null() {
        let original_len = ret as usize;
        let original = std::slice::from_raw_parts(buf as *const u8, original_len).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ServerToClient, Source::BoringSsl, original, order_guard,
        ) {
            // `buf`/`num` are the caller's own real buffer and its true
            // capacity, not just the decrypted length — real
            // growing-edit headroom.
            let written = edited.len().min(num as usize);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), buf as *mut u8, written);
            // Same protocol as every other BoringSsl hook: a growing
            // edit — whether it fully fit or had to be truncated back
            // down — gets reported either way, since the engine
            // deliberately withholds any growing BoringSsl edit from its
            // own decoder/display until it hears this (see `shared::
            // HookToEngine::EditOutcome`'s doc comment). A shrink-or-equal
            // edit always applies in full with no ambiguity to report.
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

/// Encrypt direction (plaintext -> ciphertext, client to server). Unlike
/// `read`, editing has to happen *before* the real call — the real
/// ciphertext is a direct function of the (possibly-edited) plaintext,
/// so an edit here means sending the edited bytes through the real
/// `SSL_write`, not patching the output after the fact.
unsafe extern "system" fn hooked_ssl_write(ssl: *mut c_void, buf: *const c_void, num: i32) -> i32 {
    if !buf.is_null() && num > 0 {
        let original = std::slice::from_raw_parts(buf as *const u8, num as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ClientToServer, Source::BoringSsl, original, order_guard,
        ) {
            let grew = edited.len() > num as usize;
            if grew {
                // Still report a growing edit that's about to be sent —
                // the engine withholds display/decode of any growing
                // BoringSsl edit until it hears this (see `shared::
                // HookToEngine::EditOutcome`'s doc comment).
                crate::hooks::report_edit_outcome(
                    connection_seq, chunk_seq, Direction::ClientToServer, Source::BoringSsl, edited.clone(),
                );
            }
            // No caller-owned output buffer to overflow on this side —
            // BoringSSL allocates its own ciphertext buffer internally —
            // so unlike `tls_seal_record`'s `max_out` bound, the only
            // limit here is `SSL_write`'s own `int num` parameter width.
            let edited_len = edited.len().min(i32::MAX as usize) as i32;
            let real_ret = crate::hooks::wait_for_hook(&SSL_WRITE_HOOK).call(ssl, edited.as_ptr() as *const c_void, edited_len);
            maybe_mark_tls_wrapped(ssl); // after the real call -- see its own doc comment
            // `SSL_write`'s return value means "how many bytes of *your*
            // buffer did I accept" -- like POSIX `write()`, callers treat
            // `ret < num` as a short write and retry with the rest of
            // their own buffer, and `ret > num` is flatly invalid, never
            // supposed to happen. Our edited bytes don't correspond
            // byte-for-byte with the caller's original buffer at all, so
            // neither convention can be honestly satisfied by returning
            // `edited_len` -- found live 2026-10-31: returning it
            // directly crashed the whole NetworkService process (growing
            // a header by 2 bytes produced `ret > num`, an invariant
            // violation; a large shrink produced `ret < num`, which made
            // the caller retry with a slice of its own *original*
            // buffer, appending unrelated leftover bytes after the edit
            // and corrupting the frame). The honest contract to keep is
            // coarser than per-byte accounting: did the caller's write
            // conceptually complete, or not. On success, that's "yes,
            // all of it" -- report `num`, telling the caller its entire
            // write is done, not a short write needing a retry. On
            // failure, our edited bytes don't map onto the caller's
            // buffer at all, so there's nothing sensible to report in
            // terms of `num`; surface the real outcome as-is.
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
    // `GetModuleHandleA(None)` — the main module of *this* process,
    // whatever it's actually named. Electron packages everything into
    // one binary used for every process role (main, renderer, GPU,
    // utility/NetworkService, crashpad-handler), so there's no fixed
    // module name to look for by string — and a rebranded app
    // (Discord.exe, etc.) wouldn't match a hardcoded "electron.exe"
    // lookup anyway. The byte-prefix
    // validation below is what actually decides whether this process's
    // main module is a build we trust, not the module name.
    let base = unsafe {
        match GetModuleHandleA(PCSTR::null()) {
            Ok(h) if !h.is_invalid() => h.0 as usize,
            _ => return,
        }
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
            // Expected to fail for every non-Electron process (this
            // runs in every injected process, same as openssl.rs) and
            // for an Electron process whose build doesn't match any
            // known entry -- not worth a diagnostic every time.
            continue;
        }
        let write_fn: SslWriteFn = unsafe { std::mem::transmute(write_addr as *const c_void) };
        install_at(write_fn, hooked_ssl_write, &SSL_WRITE_HOOK, "SSL_write", &build.label);

        // Best-effort: write (requests) is hooked regardless of whether
        // this build's SSL_read/SSL_free RVAs are known yet.
        if let Some(ssl_read_rva) = build.ssl_read_rva {
            let ssl_read_addr = base + ssl_read_rva;
            if validated(read_fn, lookup_fn, ssl_read_addr, &[0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54]) {
                let ssl_read_fn: SslReadFn = unsafe { std::mem::transmute(ssl_read_addr as *const c_void) };
                install_at(ssl_read_fn, hooked_ssl_read, &SSL_READ_HOOK, "SSL_read", &build.label);
            } else {
                crate::hooks::report_diagnostic(format!(
                    "electron_aead: SSL_read candidate for build '{}' did not validate -- response \
                     capture won't work for this build",
                    &build.label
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
                    "electron_aead: SSL_free candidate for build '{}' did not validate -- connection_seq reuse \
                     won't be cleaned up for this build",
                    &build.label
                ));
            }
        }
        return;
    }
}

/// Confirms a candidate address both the way `staticssl.rs` does
/// (`RtlLookupFunctionEntry` agrees a function genuinely begins exactly
/// there) and with a direct byte check against `expected_prefix` --
/// each prefix confirmed by directly reading that function's own real
/// bytes from this build's `electron.exe` on disk (`tools/pdbdump`), not
/// assumed or disassembled live.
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
                    "electron_aead: failed to enable hook for {export_label} (build {build_label}): {e}"
                ));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!(
                "electron_aead: hook installed and enabled: {export_label} (build {build_label})"
            ));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!(
                "electron_aead: failed to create detour for {export_label} (build {build_label}): {e}"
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

/// The signature table now lives in `signatures/electron_aead.json`: this fails
/// the build if that file stops parsing (the loader would otherwise
/// quietly yield an empty table) or loses a known entry.
#[cfg(test)]
mod signature_data_tests {
    #[allow(unused_imports)]
    use super::*;

    #[test]
    fn known_signatures_load_from_json() {
    // at least: the signature pipeline appends new entries, so never pin the exact count
    assert!(KNOWN_BUILDS.len() >= 3);
    let b = &KNOWN_BUILDS[0];
    assert_eq!(b.label, "electron.exe-44.9.3");
    assert_eq!((b.ssl_write_rva, b.ssl_read_rva, b.ssl_free_rva), (0x39f8f0, Some(0x27fbf60), Some(0x36cbd30)));
    assert_eq!(KNOWN_BUILDS[2].label, "electron.exe-45.5.0");
    assert_eq!(KNOWN_BUILDS[2].ssl_write_rva, 0x3c7bc0);
    }
}
