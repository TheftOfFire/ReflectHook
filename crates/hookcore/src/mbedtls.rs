//! Hooks mbedTLS's public `mbedtls_ssl_write`/`mbedtls_ssl_read` API
//! directly inside a process's own main executable -- mbedTLS is
//! designed to be embedded, and real-world consumers (embedded/IoT
//! tooling, device management utilities, some VPN clients) almost
//! always statically link it rather than shipping a separate DLL, same
//! shape of gap as `libcurl.rs`'s statically-linked LibreSSL: no
//! `GetProcAddress`-able export exists, so this needs the same
//! `staticssl::resolve_main_module_executable_sections` byte-signature
//! scan `libcurl.rs`/`rustls.rs`/`go_tls.rs` already use for their own
//! statically-linked targets.
//!
//! **No real-world target tested yet, by design for this first pass**:
//! built and verified against this project's own fixture
//! (`testapps/mbedtls-echo-client`, genuine upstream mbedTLS 2.28.10 C
//! source, statically linked via plain `gcc` -- see that fixture's own
//! README for why a hand-written C client was used instead of the
//! obvious Rust `mbedtls` crate, which hit unrelated MinGW/bindgen
//! toolchain friction). The byte-pattern signatures below are
//! consequently pinned to THIS EXACT fixture build (same
//! "signature tied to one build, not a library version" caveat every
//! other byte-pattern stack in this project already carries) --
//! unlike libcurl's curl.se official release (one build artifact many
//! real users actually run), mbedTLS has no single canonical Windows
//! build at all: every consuming app compiles its own copy, with its
//! own compiler/optimization/config choices, so THIS signature should
//! not be assumed to transfer to any real target app without fresh
//! re-derivation -- see this file's own methodology below for how to
//! redo it quickly against a different build.
//!
//! **Discovery was unusually direct for a from-scratch stack**: our own
//! fixture wasn't stripped (a plain `gcc`-produced debug-ish build, no
//! `-s`), so `nm mbedtls-echo-client.exe` gave the real, unmangled
//! `mbedtls_ssl_write`/`mbedtls_ssl_read` addresses directly -- no
//! Frida/dynamic-tracing needed to FIND the functions (their names and
//! documented C signatures are public API to begin with). Frida's own
//! `spawn` mode was tried anyway for a live ground-truth plaintext
//! check (this project's usual standard before trusting a hook target)
//! but the fixture consistently exited within a few seconds under
//! Frida instrumentation for a reason not yet root-caused (not
//! reproduced running the same binary normally) -- rather than sink
//! more time into that specific tooling interaction, went straight to
//! building the production `retour`-based hook and verifying through
//! real injection instead (this project's own actual mechanism, not a
//! Frida proxy for it), which is arguably the more relevant test anyway.
//!
//! **ABI**: plain Windows x64, confirmed via `objdump -d` against the
//! real compiled prologues -- both functions take all three arguments
//! in `rcx`/`rdx`/`r8` exactly per the ordinary calling convention
//! (`ssl: *mut c_void, buf: *mut/const u8, len: usize) -> i32`, matching
//! mbedTLS's own public, documented C signatures
//! (`int mbedtls_ssl_write(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len)`
//! / `int mbedtls_ssl_read(mbedtls_ssl_context *ssl, unsigned char *buf, size_t len)`).
//! Return value is bytes written/read, or a negative `MBEDTLS_ERR_*`
//! code -- same "non-negative is real progress" shape as OpenSSL's
//! `SSL_write`/`SSL_read`, so `openssl.rs`'s loop-until-fully-sent /
//! truncate-to-caller's-buffer patterns apply directly, unmodified.
//!
//! **No exported socket-resolution function, unlike `openssl.rs`'s
//! `SSL_get_fd`**: mbedTLS's own socket handling (`mbedtls_net_context`)
//! is just one of several interchangeable BIO implementations an app
//! can plug in via `mbedtls_ssl_set_bio` -- there's no guaranteed fixed
//! struct field to read the real fd from regardless of which BIO a
//! given app actually uses. Resolved the same way `libcurl.rs`/
//! `rustls.rs` already solve this identical problem:
//! `hooks::thread_last_socket()`, since the real `send`/`recv` call
//! happens synchronously, nested inside this very
//! `mbedtls_ssl_write`/`mbedtls_ssl_read` call.
use crate::hooks::capture_and_maybe_edit;
use retour::RawDetour;
use shared::{Direction, Source};
use std::ffi::c_void;
use std::sync::OnceLock;

static WRITE_DETOUR: OnceLock<RawDetour> = OnceLock::new();
static READ_DETOUR: OnceLock<RawDetour> = OnceLock::new();

type MbedtlsSslWriteFn = unsafe extern "system" fn(*mut c_void, *const u8, usize) -> i32;
type MbedtlsSslReadFn = unsafe extern "system" fn(*mut c_void, *mut u8, usize) -> i32;

static mut WRITE_TRAMPOLINE_ADDR: usize = 0;
static mut READ_TRAMPOLINE_ADDR: usize = 0;

// Which `ssl` pointers have already had socket resolution attempted --
// same first-call-wins gate `libcurl.rs`'s own `RESOLVED_SSL_PTRS` uses,
// for the identical reason (cheap to call from every hook body, but
// `thread_last_socket()`/`connections().alias()` only need doing once
// per connection).
static RESOLVED_SSL_PTRS: OnceLock<std::sync::Mutex<std::collections::HashSet<usize>>> = OnceLock::new();

fn resolve_and_alias_socket(ssl: *mut c_void) {
    let resolved = RESOLVED_SSL_PTRS.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    if !resolved.lock().unwrap().insert(ssl as usize) {
        return; // already resolved for this ssl pointer
    }
    if let Some(socket) = crate::hooks::thread_last_socket() {
        let socket = socket.0 as usize;
        crate::hooks::mark_tls_wrapped_socket(socket);
        crate::connections().alias(ssl as usize, socket);
    }
}

/// `testapps/mbedtls-echo-client`'s own build (mbedTLS 2.28.10, plain
/// `x86_64-w64-mingw32-gcc`, see that fixture's README for the exact
/// `build.sh`) -- re-derive before trusting this against any other
/// build. Discovery needed no RE at all to FIND these addresses (this
/// fixture ships unstripped, so `nm` gives the true address directly)
/// -- only turning the confirmed address into a wildcarded pattern,
/// which is itself fully mechanical: this project's own `sigtool`
/// (`crates/sigtool`) derived both patterns directly from the raw bytes
/// at each address (wildcarding every `CALL` target and RIP-relative
/// data displacement, its standard rule), no manual judgment call
/// involved. Confirmed via a real version-drift test: rebuilding this
/// same fixture against the ORIGINAL 2.28.x LTS release (2.28.0, vs.
/// 2.28.10 here) moved both functions to different addresses AND
/// changed their compiled bytes enough that neither pattern below
/// matches that build at all (0 matches, confirmed live) -- same
/// "pinned to one build, not a library version" result every other
/// byte-pattern stack in this project already has, but unlike most of
/// those, re-deriving a fresh pair for a new mbedTLS release needs no
/// live process, no Frida, and no human judgment at all: see
/// `refresh_mbedtls_build.py`, which rebuilds this exact fixture
/// against any requested version, re-runs this same `nm` + `sigtool`
/// pipeline, and stages a ready-to-paste replacement automatically --
/// closer to this project's Electron/rustls/quic-go auto-derive
/// category than to libcurl's "needs real manual RE" one, despite
/// using the same byte-pattern scanning mechanism at runtime.

unsafe extern "system" fn hooked_mbedtls_ssl_write(ssl: *mut c_void, buf: *const u8, len: usize) -> i32 {
    resolve_and_alias_socket(ssl);
    if !buf.is_null() && len > 0 {
        let original = std::slice::from_raw_parts(buf, len).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) =
            capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::MbedTls, original, order_guard)
        {
            // Same "loop the real call from our own owned buffer until
            // every edited byte is out, then report the ORIGINAL len
            // back" pattern as openssl.rs's hooked_ssl_write --
            // mbedtls_ssl_write is mbedTLS's public, documented write
            // entry point, same category of boundary.
            let real: MbedtlsSslWriteFn = std::mem::transmute(WRITE_TRAMPOLINE_ADDR);
            let mut total_sent = 0usize;
            while total_sent < edited.len() {
                let n = real(ssl, edited.as_ptr().add(total_sent), edited.len() - total_sent);
                if n <= 0 {
                    return n;
                }
                total_sent += n as usize;
            }
            return len as i32;
        }
    }
    let real: MbedtlsSslWriteFn = std::mem::transmute(WRITE_TRAMPOLINE_ADDR);
    real(ssl, buf, len)
}

unsafe extern "system" fn hooked_mbedtls_ssl_read(ssl: *mut c_void, buf: *mut u8, len: usize) -> i32 {
    resolve_and_alias_socket(ssl);
    let real: MbedtlsSslReadFn = std::mem::transmute(READ_TRAMPOLINE_ADDR);
    let n = real(ssl, buf, len);
    if n > 0 {
        let original = std::slice::from_raw_parts(buf as *const u8, n as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) =
            capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::MbedTls, original, order_guard)
        {
            // Bounded by the caller's own requested `len` (its real
            // buffer capacity), same role openssl.rs's `num` plays for
            // SSL_read.
            let written = edited.len().min(len);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), buf, written);
            if edited.len() > len {
                crate::hooks::report_diagnostic(
                    "mbedtls mbedtls_ssl_read: edit exceeds caller's requested length, truncating".to_string(),
                );
            }
            if edited.len() != n as usize {
                crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ServerToClient, Source::MbedTls, edited[..written].to_vec());
            }
            return written as i32;
        }
    }
    n
}

#[derive(serde::Deserialize)]
struct KnownSignature {
    label: String,
    ssl_write: String,
    ssl_read: String,
}

static KNOWN_SIGNATURES: std::sync::LazyLock<Vec<KnownSignature>> = std::sync::LazyLock::new(|| {
    crate::signatures::load("mbedtls", include_str!("../../../signatures/mbedtls.json"))
});

pub fn install() {
    let Some((read_fn, lookup_fn, base, executable_sections)) =
        crate::staticssl::resolve_main_module_executable_sections("mbedtls static scan")
    else {
        return;
    };

    match crate::staticssl::find_validated_any(read_fn, lookup_fn, base, &executable_sections, KNOWN_SIGNATURES.iter().map(|s| (s.label.as_str(), s.ssl_write.as_str()))) {
        Some((sig_label, write_addr)) => {
            crate::hooks::report_diagnostic(format!("mbedtls static scan: matched mbedtls_ssl_write via signature '{sig_label}', addr=0x{write_addr:x}"));
            match unsafe { RawDetour::new(write_addr as *const (), hooked_mbedtls_ssl_write as *const ()) } {
                Ok(detour) => {
                    unsafe {
                        WRITE_TRAMPOLINE_ADDR = detour.trampoline() as *const () as usize;
                    }
                    match unsafe { detour.enable() } {
                        Ok(()) => {
                            let _ = WRITE_DETOUR.set(detour);
                            crate::hooks::report_diagnostic("hook installed and enabled: mbedtls mbedtls_ssl_write".to_string());
                        }
                        Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for mbedtls mbedtls_ssl_write: {e}")),
                    }
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for mbedtls mbedtls_ssl_write: {e}")),
            }
        }
        None => crate::hooks::report_diagnostic("mbedtls static scan: mbedtls_ssl_write signature did not match this process".to_string()),
    }

    match crate::staticssl::find_validated_any(read_fn, lookup_fn, base, &executable_sections, KNOWN_SIGNATURES.iter().map(|s| (s.label.as_str(), s.ssl_read.as_str()))) {
        Some((sig_label, read_addr)) => {
            crate::hooks::report_diagnostic(format!("mbedtls static scan: matched mbedtls_ssl_read via signature '{sig_label}', addr=0x{read_addr:x}"));
            match unsafe { RawDetour::new(read_addr as *const (), hooked_mbedtls_ssl_read as *const ()) } {
                Ok(detour) => {
                    unsafe {
                        READ_TRAMPOLINE_ADDR = detour.trampoline() as *const () as usize;
                    }
                    match unsafe { detour.enable() } {
                        Ok(()) => {
                            let _ = READ_DETOUR.set(detour);
                            crate::hooks::report_diagnostic("hook installed and enabled: mbedtls mbedtls_ssl_read".to_string());
                        }
                        Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for mbedtls mbedtls_ssl_read: {e}")),
                    }
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for mbedtls mbedtls_ssl_read: {e}")),
            }
        }
        None => crate::hooks::report_diagnostic("mbedtls static scan: mbedtls_ssl_read signature did not match this process".to_string()),
    }
}

pub fn uninstall() {
    if let Some(detour) = WRITE_DETOUR.get() {
        unsafe {
            let _ = detour.disable();
        }
    }
    if let Some(detour) = READ_DETOUR.get() {
        unsafe {
            let _ = detour.disable();
        }
    }
}

/// The signature table lives in `signatures/mbedtls.json`; the signature pipeline
/// appends new builds to it. This fails the build if the file stops parsing
/// (the loader would otherwise quietly yield an empty table), if the original
/// entry is lost, or if any entry holds a malformed pattern.
#[cfg(test)]
mod signature_data_tests {
    use super::*;

    #[test]
    fn known_signatures_load_from_json() {
        // at least: the pipeline appends entries, so never pin the exact count
        assert!(KNOWN_SIGNATURES.len() >= 1);
        assert_eq!(KNOWN_SIGNATURES[0].label, "mbedtls-2.28.10-x64");
        for sig in KNOWN_SIGNATURES.iter() {
        assert!(crate::signatures::is_valid_pattern(&sig.ssl_write), "ssl_write in {}", sig.label);
        assert!(crate::signatures::is_valid_pattern(&sig.ssl_read), "ssl_read in {}", sig.label);
        }
    }
}
