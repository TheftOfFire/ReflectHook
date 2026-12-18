//! Hooks wolfSSL's public `wolfSSL_write`/`wolfSSL_read` API directly
//! inside a process's own main executable -- same shape of gap as
//! `mbedtls.rs`: wolfSSL is designed to be embedded (common in
//! embedded/IoT-oriented Windows tooling, device management utilities,
//! some VPN clients), ships NO prebuilt Windows binaries at all
//! (confirmed live: its GitHub releases carry only source tarballs +
//! signatures, no `.exe`/`.dll`), so this needs the same statically-
//! linked main-module byte-signature scan `libcurl.rs`/`mbedtls.rs`/
//! `rustls.rs`/`go_tls.rs` already use.
//!
//! **No real-world target app tested, same caveat as `mbedtls.rs` and
//! for the same reason**: no canonical real-world wolfSSL Windows build
//! exists to target -- every consuming app compiles its own copy. Built
//! and verified entirely against this project's own new fixture,
//! `testapps/wolfssl-echo-client` (plain hand-written C, not a Rust
//! crate -- same reasoning as `mbedtls-echo-client`'s own fixture,
//! which already proved this is simpler and more reliable than fighting
//! a Rust-bindings-generator toolchain for this class of embedded C
//! library on this environment). The byte signatures are consequently
//! pinned to that one exact fixture build, same caveat every other
//! byte-pattern stack in this project already carries.
//!
//! **Discovery was unusually direct, same reason as `mbedtls.rs`**: the
//! fixture is never stripped (plain `gcc`, no `-s`), so
//! `nm wolfssl-echo-client.exe` gives the real, unmangled
//! `wolfSSL_write`/`wolfSSL_read` addresses directly -- no RE needed to
//! FIND the functions at all. Byte-pattern derivation used this
//! project's own `sigtool` (`crates/sigtool`), same as `mbedtls.rs`.
//!
//! **ABI**: plain Windows x64, confirmed via the real compiled
//! prologues -- matches wolfSSL's own public, documented C signatures
//! exactly: `int wolfSSL_write(WOLFSSL* ssl, const void* data, int sz)`
//! / `int wolfSSL_read(WOLFSSL* ssl, void* data, int sz)`. Note `sz` is
//! a plain `int` here, NOT `size_t` the way mbedTLS's/OpenSSL's own
//! read/write take it -- confirmed from wolfSSL's own header
//! (`wolfssl/ssl.h`), not assumed from the other stacks' shape. Return
//! value is bytes written/read, or a negative/zero error code -- same
//! "non-negative is real progress" shape as every other TLS library
//! this project hooks, so the existing loop-until-fully-sent /
//! truncate-to-caller's-buffer patterns apply directly, unmodified.
//!
//! **No exported socket-resolution function, same problem `mbedtls.rs`/
//! `libcurl.rs`/`rustls.rs` already solve**: resolved identically, via
//! `hooks::thread_last_socket()`, since the real `send`/`recv` call
//! happens synchronously, nested inside this very
//! `wolfSSL_write`/`wolfSSL_read` call.
use crate::hooks::capture_and_maybe_edit;
use retour::RawDetour;
use shared::{Direction, Source};
use std::ffi::c_void;
use std::sync::OnceLock;

static WRITE_DETOUR: OnceLock<RawDetour> = OnceLock::new();
static READ_DETOUR: OnceLock<RawDetour> = OnceLock::new();

type WolfSslWriteFn = unsafe extern "system" fn(*mut c_void, *const u8, i32) -> i32;
type WolfSslReadFn = unsafe extern "system" fn(*mut c_void, *mut u8, i32) -> i32;

static mut WRITE_TRAMPOLINE_ADDR: usize = 0;
static mut READ_TRAMPOLINE_ADDR: usize = 0;

// Which `ssl` pointers have already had socket resolution attempted --
// same first-call-wins gate `mbedtls.rs`/`libcurl.rs` already use.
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

/// `testapps/wolfssl-echo-client`'s own build (wolfSSL 5.9.4-stable,
/// plain `x86_64-w64-mingw32-gcc`, see that fixture's README for the
/// exact `build.sh` and the official-template `user_settings.h` it
/// builds from) -- re-derive via that fixture's own `build.sh` +
/// `nm` + `sigtool` pipeline (see `refresh_wolfssl_build.py`) before
/// trusting this against any other build.

unsafe extern "system" fn hooked_wolfssl_write(ssl: *mut c_void, data: *const u8, sz: i32) -> i32 {
    resolve_and_alias_socket(ssl);
    if !data.is_null() && sz > 0 {
        let original = std::slice::from_raw_parts(data, sz as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) =
            capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::WolfSsl, original, order_guard)
        {
            // Same "loop the real call from our own owned buffer until
            // every edited byte is out, then report the ORIGINAL sz
            // back" pattern as openssl.rs's/mbedtls.rs's own write hook
            // -- wolfSSL_write is wolfSSL's public, documented write
            // entry point, same category of boundary.
            let real: WolfSslWriteFn = std::mem::transmute(WRITE_TRAMPOLINE_ADDR);
            let mut total_sent = 0usize;
            while total_sent < edited.len() {
                let n = real(ssl, edited.as_ptr().add(total_sent), (edited.len() - total_sent) as i32);
                if n <= 0 {
                    return n;
                }
                total_sent += n as usize;
            }
            return sz;
        }
    }
    let real: WolfSslWriteFn = std::mem::transmute(WRITE_TRAMPOLINE_ADDR);
    real(ssl, data, sz)
}

unsafe extern "system" fn hooked_wolfssl_read(ssl: *mut c_void, data: *mut u8, sz: i32) -> i32 {
    resolve_and_alias_socket(ssl);
    let real: WolfSslReadFn = std::mem::transmute(READ_TRAMPOLINE_ADDR);
    let n = real(ssl, data, sz);
    if n > 0 {
        let original = std::slice::from_raw_parts(data as *const u8, n as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) =
            capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::WolfSsl, original, order_guard)
        {
            // Bounded by the caller's own requested `sz` (its real
            // buffer capacity), same role openssl.rs's `num`/mbedtls.rs's
            // `len` play for their own read hooks.
            let written = edited.len().min(sz as usize);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), data, written);
            if edited.len() > sz as usize {
                crate::hooks::report_diagnostic(
                    "wolfssl wolfSSL_read: edit exceeds caller's requested length, truncating".to_string(),
                );
            }
            if edited.len() != n as usize {
                crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ServerToClient, Source::WolfSsl, edited[..written].to_vec());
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
    crate::signatures::load("wolfssl", include_str!("../../../signatures/wolfssl.json"))
});

pub fn install() {
    let Some((read_fn, lookup_fn, base, executable_sections)) =
        crate::staticssl::resolve_main_module_executable_sections("wolfssl static scan")
    else {
        return;
    };

    match crate::staticssl::find_validated_any(read_fn, lookup_fn, base, &executable_sections, KNOWN_SIGNATURES.iter().map(|s| (s.label.as_str(), s.ssl_write.as_str()))) {
        Some((sig_label, write_addr)) => {
            crate::hooks::report_diagnostic(format!("wolfssl static scan: matched wolfSSL_write via signature '{sig_label}', addr=0x{write_addr:x}"));
            match unsafe { RawDetour::new(write_addr as *const (), hooked_wolfssl_write as *const ()) } {
                Ok(detour) => {
                    unsafe {
                        WRITE_TRAMPOLINE_ADDR = detour.trampoline() as *const () as usize;
                    }
                    match unsafe { detour.enable() } {
                        Ok(()) => {
                            let _ = WRITE_DETOUR.set(detour);
                            crate::hooks::report_diagnostic("hook installed and enabled: wolfssl wolfSSL_write".to_string());
                        }
                        Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for wolfssl wolfSSL_write: {e}")),
                    }
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for wolfssl wolfSSL_write: {e}")),
            }
        }
        None => crate::hooks::report_diagnostic("wolfssl static scan: wolfSSL_write signature did not match this process".to_string()),
    }

    match crate::staticssl::find_validated_any(read_fn, lookup_fn, base, &executable_sections, KNOWN_SIGNATURES.iter().map(|s| (s.label.as_str(), s.ssl_read.as_str()))) {
        Some((sig_label, read_addr)) => {
            crate::hooks::report_diagnostic(format!("wolfssl static scan: matched wolfSSL_read via signature '{sig_label}', addr=0x{read_addr:x}"));
            match unsafe { RawDetour::new(read_addr as *const (), hooked_wolfssl_read as *const ()) } {
                Ok(detour) => {
                    unsafe {
                        READ_TRAMPOLINE_ADDR = detour.trampoline() as *const () as usize;
                    }
                    match unsafe { detour.enable() } {
                        Ok(()) => {
                            let _ = READ_DETOUR.set(detour);
                            crate::hooks::report_diagnostic("hook installed and enabled: wolfssl wolfSSL_read".to_string());
                        }
                        Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for wolfssl wolfSSL_read: {e}")),
                    }
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for wolfssl wolfSSL_read: {e}")),
            }
        }
        None => crate::hooks::report_diagnostic("wolfssl static scan: wolfSSL_read signature did not match this process".to_string()),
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

/// The signature table lives in `signatures/wolfssl.json`; the signature pipeline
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
        assert_eq!(KNOWN_SIGNATURES[0].label, "wolfssl-5.9.4-stable-x64");
        for sig in KNOWN_SIGNATURES.iter() {
        assert!(crate::signatures::is_valid_pattern(&sig.ssl_write), "ssl_write in {}", sig.label);
        assert!(crate::signatures::is_valid_pattern(&sig.ssl_read), "ssl_read in {}", sig.label);
        }
    }
}
