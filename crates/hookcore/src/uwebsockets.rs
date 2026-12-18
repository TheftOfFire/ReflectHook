//! Locates BoringSSL's `SSL_read`/`SSL_write` inside uWebSockets.js's
//! prebuilt native Node addon (`uws_win32_x64_<abi>.node`) by byte-
//! signature scanning against THAT module specifically, not the host
//! process's main executable — see `staticssl.rs`'s own module doc for
//! the general shape of this technique (a statically-linked TLS library
//! has no exported `SSL_write`/`SSL_read` for `openssl.rs`'s normal
//! dynamic-export path to find).
//!
//! Genuinely different from every other entry in this crate's TLS
//! coverage: the target function doesn't live in the host process's
//! main module at all (unlike `staticssl.rs`'s Node signatures), nor in
//! a DLL loadable by a fixed, predictable name (unlike `openssl.rs`'s
//! `CANDIDATE_MODULES`) — it's in a SEPARATE `.node` addon DLL, whose
//! own filename varies by the host Node's ABI version
//! (`NODE_MODULE_VERSION`, e.g. `..._127.node`, `..._137.node`), loaded
//! alongside Node's own, entirely unrelated, independent OpenSSL build
//! in the SAME process. Confirmed real, not speculative: uWebSockets.js
//! vendors BoringSSL (NOT OpenSSL — an earlier, web-search-based
//! assumption this project briefly held, corrected 2026-11-24 by
//! checking the actual shipped binary's bytes directly).
//!
//! See the project's own `uwebsockets_signature_fetch_howto` memory file
//! for the full reproducible derivation recipe for a NEW uWebSockets.js
//! release — summary: no PDB, no useful exports beyond Node-API glue, no
//! Function ID analyzer available, no working `xrefs`. Found via a real
//! static anchor (`SSL_CTX_set_min_proto_version(ctx, 0x0303)` inside
//! `SSLApp()`'s own constructor chain) plus tracing libuv's own
//! `uv_poll_start` callback (uSockets rides Node's own libuv for its
//! actual I/O on Windows, not a separate IOCP of its own) down to the
//! real `recv`/`send` calls, then taking the enclosing function in each
//! case. Both addresses live-confirmed 2026-11-24 with real decrypted/
//! pre-encrypt HTTP plaintext over a real `uWS.SSLApp()` connection, not
//! just a byte/structural match.
//!
//! **Own dedicated hook slots, deliberately not `openssl.rs`'s shared
//! `WRITE_HOOK`/`READ_HOOK`.** First attempt reused those (same
//! function ABI — BoringSSL's `SSL_write`/`SSL_read` share OpenSSL's
//! exact legacy signature, `int(SSL*, void*, int)`) and installed this
//! scan only when they were still empty after `staticssl.rs` ran. That's
//! a real bug, not a hypothetical: Node's OWN bundled OpenSSL lives in
//! the host `node.exe`'s main module REGARDLESS of whether the app ever
//! calls into it, so `staticssl.rs`'s main-module scan coincidentally
//! matches and fills both slots on every single Node process — even one
//! whose only real TLS traffic goes through uWebSockets.js's own,
//! completely separate BoringSSL build — permanently starving this scan
//! of a turn. Fixed by giving this file its own slots and hook bodies —
//! a process legitimately having more than one independent TLS stack
//! active at once isn't a corner case here, it's the normal shape of a
//! Node app that happens to use this library.
//! Tagged `Source::BoringSsl` (not `OpenSsl`) — that's what it really is,
//! and it's what makes the engine apply the right growing-edit protocol
//! (see `hooked_ssl_write`/`hooked_ssl_read` below).

use crate::hooks::capture_and_maybe_edit;
use crate::signature::Pattern;
use retour::GenericDetour;
use shared::{Direction, Source};
use std::ffi::c_void;
use std::sync::OnceLock;

type SslReadFn = unsafe extern "system" fn(*mut c_void, *mut u8, i32) -> i32;
type SslWriteFn = unsafe extern "system" fn(*mut c_void, *const u8, i32) -> i32;

static READ_HOOK: OnceLock<GenericDetour<SslReadFn>> = OnceLock::new();
static WRITE_HOOK: OnceLock<GenericDetour<SslWriteFn>> = OnceLock::new();

#[derive(serde::Deserialize)]
struct KnownSignature {
    label: String,
    /// Case-insensitive prefix match against the loaded module's own
    /// base name (not a full path) — uWebSockets.js ships one prebuilt
    /// `.node` file per Node ABI version, all sharing this same prefix.
    module_name_prefix: String,
    ssl_write: String,
    ssl_read: String,
}

/// One confirmed-real entry so far: uWebSockets.js release tag
/// `v20.71.0`, win32/x64, matched against `uws_win32_x64_137.node`
/// (Node ABI 137). Extracted via REA/Ghidra against a real downloaded
/// copy and live-confirmed via Frida against a real `uWS.SSLApp()`
/// fixture — see `uwebsockets_signature_fetch_howto` for the full
/// derivation. Exact byte match, no wildcards: unlike this crate's other
/// static signatures (which cover independently-*compiled* targets that
/// can legitimately vary build to build), this one targets one exact,
/// pinned, git-committed binary blob — the same bytes every time this
/// exact release tag is installed, so wildcarding call/lea targets
/// would only add risk, not tolerance, for this entry. A different
/// uWebSockets.js release needs its own freshly-extracted entry, same
/// as every other build-specific signature in this crate.
static KNOWN_SIGNATURES: std::sync::LazyLock<Vec<KnownSignature>> = std::sync::LazyLock::new(|| {
    crate::signatures::load("uwebsockets", include_str!("../../../signatures/uwebsockets.json"))
});

/// Decrypt direction (ciphertext -> plaintext, server to client — the
/// response our own injected process, acting as the TLS server for a
/// normal `uWS.SSLApp()` listener, sends back). Same bound as
/// `openssl.rs`'s own `hooked_ssl_read`: the caller's real buffer
/// capacity (`num`), not just how many bytes this call happened to
/// receive — and same `Source::BoringSsl` growing-edit report protocol
/// `electron_aead.rs`'s own `SSL_read` hook uses (see this file's own doc
/// comment, and `shared::HookToEngine::EditOutcome`'s, for why that
/// exists): the engine withholds a growing `BoringSsl` edit from its own
/// decoder/display until it hears back what was *actually* written,
/// since a caller-owned fixed buffer can legitimately reject growth.
unsafe extern "system" fn hooked_ssl_read(ssl: *mut c_void, buf: *mut u8, num: i32) -> i32 {
    let n = crate::hooks::wait_for_hook(&READ_HOOK).call(ssl, buf, num);
    if n > 0 {
        let original_len = n as usize;
        let original = std::slice::from_raw_parts(buf as *const u8, original_len).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ServerToClient, Source::BoringSsl, original, order_guard,
        ) {
            let written = edited.len().min(num as usize);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), buf, written);
            if edited.len() > original_len {
                crate::hooks::report_edit_outcome(
                    connection_seq, chunk_seq, Direction::ServerToClient, Source::BoringSsl, edited[..written].to_vec(),
                );
            }
            return written as i32;
        }
    }
    n
}

/// Encrypt direction (plaintext -> ciphertext, client to server — a
/// request our injected process sends out, or a response it writes
/// back; same wrapper either way). Same multi-call loop as `openssl.rs`'s
/// own `hooked_ssl_write`: `SSL_write`'s own buffer is caller-owned,
/// read-only input, so an edit is always written from its own memory,
/// and a growing edit always applies in full here — `SSL_write` has no
/// `tls_seal_record`-style fixed output buffer to reject it, unlike the
/// case `EditOutcome`'s doc comment was written against — but
/// `Source::BoringSsl` is a process-wide tag, not a per-function one, so
/// this still reports the outcome for every growing edit, same as the
/// read side, to satisfy the engine's one shared protocol for this
/// source.
unsafe extern "system" fn hooked_ssl_write(ssl: *mut c_void, buf: *const u8, num: i32) -> i32 {
    if !buf.is_null() && num > 0 {
        let original = std::slice::from_raw_parts(buf, num as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) = capture_and_maybe_edit(
            connection_seq, chunk_seq, Direction::ClientToServer, Source::BoringSsl, original, order_guard,
        ) {
            if edited.len() > num as usize {
                crate::hooks::report_edit_outcome(
                    connection_seq, chunk_seq, Direction::ClientToServer, Source::BoringSsl, edited.clone(),
                );
            }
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

pub fn install() {
    if WRITE_HOOK.get().is_some() && READ_HOOK.get().is_some() {
        return;
    }
    for sig in KNOWN_SIGNATURES.iter() {
        let Some(module_base) = crate::staticssl::find_module_by_prefix(&sig.module_name_prefix) else {
            crate::hooks::report_diagnostic(format!(
                "uWebSockets.js static scan: no loaded module starting with '{}', skipping signature '{}'",
                &sig.module_name_prefix, &sig.label
            ));
            continue;
        };
        let Some((read_fn, lookup_fn, base, sections)) =
            crate::staticssl::resolve_executable_sections_at(module_base, "uWebSockets.js static scan")
        else {
            continue;
        };

        let write_pattern = Pattern::parse(&sig.ssl_write);
        let read_pattern = Pattern::parse(&sig.ssl_read);
        let write_addr = crate::staticssl::find_validated(read_fn, lookup_fn, base, &sections, &write_pattern);
        let read_addr = crate::staticssl::find_validated(read_fn, lookup_fn, base, &sections, &read_pattern);

        match (write_addr, read_addr) {
            (Some(w), Some(r)) => {
                crate::hooks::report_diagnostic(format!(
                    "uWebSockets.js static scan: matched signature set '{}', SSL_write=0x{:x} SSL_read=0x{:x}",
                    &sig.label, w, r
                ));
                let write_fn: SslWriteFn = unsafe { std::mem::transmute(w as *const c_void) };
                let read_fn2: SslReadFn = unsafe { std::mem::transmute(r as *const c_void) };
                install_at(write_fn, hooked_ssl_write, &WRITE_HOOK, "SSL_write", &sig.label);
                install_at(read_fn2, hooked_ssl_read, &READ_HOOK, "SSL_read", &sig.label);
                return;
            }
            _ => {
                crate::hooks::report_diagnostic(format!(
                    "uWebSockets.js static scan: signature set '{}' did not match module '{}'",
                    &sig.label, &sig.module_name_prefix
                ));
            }
        }
    }
}

fn install_at<F>(target: F, detour: F, slot: &OnceLock<GenericDetour<F>>, export_label: &str, source_label: &str)
where
    F: retour::Function + Copy,
{
    match unsafe { GenericDetour::<F>::new(target, detour) } {
        Ok(hook) => {
            if let Err(e) = unsafe { hook.enable() } {
                crate::hooks::report_diagnostic(format!(
                    "failed to enable hook for {export_label} (via {source_label}): {e}"
                ));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!(
                "hook installed and enabled: {export_label} (via {source_label})"
            ));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!(
                "failed to create detour for {export_label} (via {source_label}): {e}"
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
}

/// The signature table now lives in `signatures/uwebsockets.json`: this fails
/// the build if that file stops parsing (the loader would otherwise
/// quietly yield an empty table) or loses a known entry.
#[cfg(test)]
mod signature_data_tests {
    #[allow(unused_imports)]
    use super::*;

    #[test]
    fn known_signatures_load_from_json() {
    // at least: the signature pipeline appends new entries, so never pin the exact count
    assert!(KNOWN_SIGNATURES.len() >= 1);
    assert_eq!(KNOWN_SIGNATURES[0].module_name_prefix, "uws_win32_x64_");
    assert!(KNOWN_SIGNATURES[0].label.starts_with("uwebsockets.js-v20.71.0"));
    assert!(KNOWN_SIGNATURES
        .iter()
        .all(|s| crate::signatures::is_valid_pattern(&s.ssl_write) && crate::signatures::is_valid_pattern(&s.ssl_read)));
    }
}
