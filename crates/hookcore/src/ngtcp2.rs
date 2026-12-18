//! Hooks `ngtcp2`'s own generic AEAD packet-protection wrappers
//! (`ngtcp2_crypto_encrypt`/`ngtcp2_crypto_decrypt`) -- the real
//! HTTP/3-over-QUIC transport curl.exe uses when built with `--http3`
//! (confirmed live 2026-12-08: the official MSYS2 `curl` package, the
//! exact build `libcurl.rs` already targets for its own TCP-TLS hook,
//! dynamically links `libngtcp2-16.dll`/`libngtcp2_crypto_ossl-0.dll`/
//! `libnghttp3-9.dll` -- a second, entirely separate HTTP/3 transport
//! from every QUIC implementation this project already covers
//! (Chromium's own QUICHE in `quic_aead.rs`, standalone Rust `quinn` in
//! `rustls_quic.rs`, Go's `quic-go` in `quic_go.rs`), and genuinely
//! real-world: this is the SAME curl build real users actually run,
//! not a hypothetical).
//!
//! **Discovery needed NO RE at all** -- unlike every other QUIC
//! implementation above (all needed either Frida/live-tracing or
//! Rust/Go-ABI byte-signature derivation), `ngtcp2_crypto_encrypt`/
//! `ngtcp2_crypto_decrypt` are plain, publicly documented, PLAINLY
//! EXPORTED C functions (confirmed via a direct PE export-table scan of
//! `libngtcp2_crypto_ossl-0.dll`) with a stable, generic, backend-
//! agnostic signature straight from `ngtcp2`'s own public
//! `ngtcp2_crypto.h` header -- the easiest QUIC discovery this project
//! has had, same "zero-RE, plain export lookup" category as
//! `nss.rs`/`gnutls.rs`, not the Rust/Go-ABI/byte-signature QUIC
//! precedents above.
//!
//! ```c
//! int ngtcp2_crypto_encrypt(uint8_t *dest, const ngtcp2_crypto_aead *aead,
//!     const ngtcp2_crypto_aead_ctx *aead_ctx, const uint8_t *plaintext,
//!     size_t plaintextlen, const uint8_t *nonce, size_t noncelen,
//!     const uint8_t *aad, size_t aadlen);
//! int ngtcp2_crypto_decrypt(uint8_t *dest, const ngtcp2_crypto_aead *aead,
//!     const ngtcp2_crypto_aead_ctx *aead_ctx, const uint8_t *ciphertext,
//!     size_t ciphertextlen, const uint8_t *nonce, size_t noncelen,
//!     const uint8_t *aad, size_t aadlen);
//! ```
//! Per `ngtcp2`'s own header doc: `dest` holds exactly `plaintextlen +
//! aead->max_overhead` bytes on encrypt, or `ciphertextlen -
//! aead->max_overhead` bytes on decrypt -- `max_overhead` is the AEAD
//! tag size (16 bytes for both AES-GCM and ChaCha20-Poly1305, every
//! cipher QUIC uses) -- the exact same "16-byte tag slack" growth
//! headroom `rustls_quic.rs`'s own decrypt side already established,
//! reused here unchanged. `dest` and `plaintext`/`ciphertext` may alias
//! (in-place operation is explicitly supported).
//!
//! **Connection identity**: same known limitation and same fix as
//! `rustls_quic.rs` -- keyed by `thread_last_socket()` (the real UDP
//! socket, set by `udp.rs`'s own `sendto`/`recvfrom`/`WSASendTo`/
//! `WSARecvFrom` hooks immediately before/after this call on the same
//! thread), falling back to `aead_ctx`'s own address if unavailable.
//!
//! Fed into the engine with `Source::Quic`, the same tag every other
//! QUIC implementation here uses -- QUIC's wire format is protocol-
//! standardized, not implementation-specific, so the engine's existing
//! QUIC frame decoder needs no changes to also handle ngtcp2-produced
//! traffic.
//!
//! **Encrypt-direction growth policy**: same as `rustls_quic.rs`'s own
//! encrypt side and for the identical reason -- `ngtcp2_crypto_encrypt`
//! has no way to report a changed length back to its own caller (it
//! returns a plain `int` status, not a length), and `ngtcp2`'s internal
//! packet writer already committed the outer packet's own length/
//! padding budget before calling this. Same-length edits apply in
//! place; a shrink is zero-padded back out to the original
//! `plaintextlen` (real, valid QUIC PADDING semantics, RFC 9000 §19.1,
//! not a hack) so the real call still encrypts exactly as many bytes as
//! the caller already committed to; growth beyond `plaintextlen` is
//! declined with a diagnostic rather than guessed at.

use retour::GenericDetour;
use shared::{Direction, Source};
use std::sync::OnceLock;

/// Every DLL name a crypto-backend build of `ngtcp2` might ship under --
/// confirmed `libngtcp2_crypto_ossl-0.dll` via the real MSYS2 `curl`
/// package (OpenSSL backend, matching this project's own
/// `CANDIDATE_MODULES`-style default-first-match convention elsewhere);
/// `libngtcp2_crypto_gnutls-8.dll` (the GnuTLS-backed build ngtcp2 also
/// ships) listed defensively, not yet confirmed against a real build
/// that actually uses it.
const CANDIDATE_MODULES: &[&str] = &["libngtcp2_crypto_ossl-0.dll", "libngtcp2_crypto_gnutls-8.dll"];

type CryptoEncryptFn = unsafe extern "system" fn(
    *mut u8,              // dest
    *const core::ffi::c_void, // aead
    *const core::ffi::c_void, // aead_ctx
    *const u8,             // plaintext
    usize,                 // plaintextlen
    *const u8,             // nonce
    usize,                 // noncelen
    *const u8,             // aad
    usize,                 // aadlen
) -> i32;
type CryptoDecryptFn = unsafe extern "system" fn(
    *mut u8,              // dest
    *const core::ffi::c_void, // aead
    *const core::ffi::c_void, // aead_ctx
    *const u8,             // ciphertext
    usize,                 // ciphertextlen
    *const u8,             // nonce
    usize,                 // noncelen
    *const u8,             // aad
    usize,                 // aadlen
) -> i32;

static ENCRYPT_HOOK: OnceLock<GenericDetour<CryptoEncryptFn>> = OnceLock::new();
static DECRYPT_HOOK: OnceLock<GenericDetour<CryptoDecryptFn>> = OnceLock::new();

fn identity_key(aead_ctx: *const core::ffi::c_void) -> usize {
    match crate::hooks::thread_last_socket() {
        Some(s) => {
            // Found live 2026-12-08 testing this module against real
            // curl.exe HTTP/3 traffic: every captured packet was ALSO
            // showing up as duplicate raw `PlainSocket` noise via
            // `udp.rs`'s own `sendto`/`recvfrom` hooks. Root cause: this
            // module (and, confirmed by checking, `rustls_quic.rs`/
            // `quic_go.rs` too -- a real, previously-undiscovered gap in
            // both, now also fixed) never actually called
            // `mark_tls_wrapped_socket` the way every OTHER TLS/QUIC
            // hook in this project does (`quic_aead.rs` for Chromium's
            // own QUIC already did). Calling it here, the first time
            // this socket is seen, is the fix.
            crate::hooks::mark_tls_wrapped_socket(s.0 as usize);
            s.0 as usize
        }
        None => aead_ctx as usize,
    }
}

unsafe extern "system" fn hooked_encrypt(
    dest: *mut u8,
    aead: *const core::ffi::c_void,
    aead_ctx: *const core::ffi::c_void,
    plaintext: *const u8,
    plaintextlen: usize,
    nonce: *const u8,
    noncelen: usize,
    aad: *const u8,
    aadlen: usize,
) -> i32 {
    if plaintext.is_null() || plaintextlen == 0 {
        return crate::hooks::wait_for_hook(&ENCRYPT_HOOK)
            .call(dest, aead, aead_ctx, plaintext, plaintextlen, nonce, noncelen, aad, aadlen);
    }
    let original = std::slice::from_raw_parts(plaintext, plaintextlen).to_vec();
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key(aead_ctx));
    let Some(edited) = crate::hooks::capture_and_maybe_edit_quic_impl(
        connection_seq,
        chunk_seq,
        Direction::ClientToServer,
        Source::Quic,
        original,
        order_guard,
        Some(shared::QuicImpl::Ngtcp2),
    ) else {
        return crate::hooks::wait_for_hook(&ENCRYPT_HOOK)
            .call(dest, aead, aead_ctx, plaintext, plaintextlen, nonce, noncelen, aad, aadlen);
    };
    if edited.len() > plaintextlen {
        crate::hooks::report_diagnostic(format!(
            "ngtcp2 crypto encrypt: edit ({} bytes) exceeds original plaintext capacity ({plaintextlen} bytes) -- declining rather than growing",
            edited.len()
        ));
        return crate::hooks::wait_for_hook(&ENCRYPT_HOOK)
            .call(dest, aead, aead_ctx, plaintext, plaintextlen, nonce, noncelen, aad, aadlen);
    }
    // `plaintext` is `const` from ngtcp2's own perspective, but it's the
    // same caller-owned buffer `dest` is allowed to alias -- writing the
    // edit into it (same as every other in-place QUIC/TLS hook in this
    // project) before the real call reads it is the only way to deliver
    // an edit here, since this function has no out-length parameter to
    // report a change through.
    let plaintext_mut = plaintext as *mut u8;
    let shrunk = edited.len() != plaintextlen;
    std::ptr::copy_nonoverlapping(edited.as_ptr(), plaintext_mut, edited.len());
    if shrunk {
        // Real, valid QUIC PADDING framing (RFC 9000 S19.1) filling the
        // gap, not a hack -- see this module's own doc comment for why
        // the length argument itself must stay unchanged.
        std::ptr::write_bytes(plaintext_mut.add(edited.len()), 0, plaintextlen - edited.len());
    }
    let ret = crate::hooks::wait_for_hook(&ENCRYPT_HOOK)
        .call(dest, aead, aead_ctx, plaintext, plaintextlen, nonce, noncelen, aad, aadlen);
    if shrunk {
        crate::hooks::report_edit_outcome_quic_impl(
            connection_seq,
            chunk_seq,
            Direction::ClientToServer,
            Source::Quic,
            edited,
            Some(shared::QuicImpl::Ngtcp2),
        );
    }
    ret
}

unsafe extern "system" fn hooked_decrypt(
    dest: *mut u8,
    aead: *const core::ffi::c_void,
    aead_ctx: *const core::ffi::c_void,
    ciphertext: *const u8,
    ciphertextlen: usize,
    nonce: *const u8,
    noncelen: usize,
    aad: *const u8,
    aadlen: usize,
) -> i32 {
    let ret = crate::hooks::wait_for_hook(&DECRYPT_HOOK)
        .call(dest, aead, aead_ctx, ciphertext, ciphertextlen, nonce, noncelen, aad, aadlen);
    if ret != 0 || dest.is_null() || ciphertextlen == 0 {
        return ret;
    }
    // Real plaintext length isn't reported back through any parameter
    // here either -- it's deterministically `ciphertextlen -
    // aead->max_overhead`, but `max_overhead` isn't something this hook
    // reads (the `ngtcp2_crypto_aead` struct's own layout is private to
    // ngtcp2's internals, not documented ABI) -- QUIC's AEAD tag is
    // always exactly 16 bytes for every cipher it uses (AES-GCM and
    // ChaCha20-Poly1305 alike), same fixed constant `rustls_quic.rs`'s
    // own decrypt side already relies on, so that's used directly
    // rather than trying to read a private struct field.
    const TAG_LEN: usize = 16;
    if ciphertextlen <= TAG_LEN {
        return ret;
    }
    let len = ciphertextlen - TAG_LEN;
    let original = std::slice::from_raw_parts(dest, len).to_vec();
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key(aead_ctx));
    let Some(edited) = crate::hooks::capture_and_maybe_edit_quic_impl(
        connection_seq,
        chunk_seq,
        Direction::ServerToClient,
        Source::Quic,
        original,
        order_guard,
        Some(shared::QuicImpl::Ngtcp2),
    ) else {
        return ret;
    };
    // Same growth/shrink reasoning as rustls_quic.rs's own decrypt side:
    // shrinking is always safe (the engine's shared QUIC frame
    // reencoder rebuilds the whole packet payload contiguously), and
    // growth has real headroom up to the stripped 16-byte AEAD tag's
    // own space (no longer needed once this call's integrity check has
    // already passed) -- beyond that there is no more guaranteed-safe
    // room, since anything past `ciphertextlen` could belong to a
    // coalesced subsequent packet in the same datagram.
    let capacity = ciphertextlen;
    if edited.len() > capacity {
        crate::hooks::report_diagnostic(format!(
            "ngtcp2 crypto decrypt: edit ({} bytes) exceeds available capacity ({capacity} bytes, original {len} + {TAG_LEN}-byte tag slack) -- declining rather than truncating",
            edited.len()
        ));
        return ret;
    }
    let written = edited.len();
    std::ptr::copy_nonoverlapping(edited.as_ptr(), dest, written);
    if written != len {
        // REAL BUG, found+fixed 2026-12-08 live against this project's
        // own `h3-echo-server` fixture: a shrink here was writing the
        // edited bytes but never clearing the vacated tail, unlike this
        // same module's own `hooked_encrypt` (which zero-pads on
        // shrink). `ngtcp2_crypto_decrypt` has no out-length parameter
        // -- the real caller already computed `len` for itself before
        // this call and will treat every byte up to `len` as valid
        // plaintext no matter what this hook does, so the STALE,
        // unwritten original bytes past `written` were getting parsed
        // by the real ngtcp2/nghttp3 stack as more frame data, silently
        // corrupting the HTTP/3 stream. First caught because this is
        // the first time a shrink here ever actually SUCCEEDED end to
        // end: every earlier attempt against a real public server was
        // blocked before reaching this code at all (packet
        // fragmentation, or mock-engine's own frame-walker gap -- see
        // its own `quic_locate_stream_frame` fix, same session). Same
        // real, valid QUIC PADDING framing (RFC 9000 S19.1) `hooked_
        // encrypt` already uses for the identical reason.
        if written < len {
            std::ptr::write_bytes(dest.add(written), 0, len - written);
        }
        crate::hooks::report_edit_outcome_quic_impl(
            connection_seq,
            chunk_seq,
            Direction::ServerToClient,
            Source::Quic,
            edited,
            Some(shared::QuicImpl::Ngtcp2),
        );
    }
    ret
}

pub fn install() {
    install_first_available::<CryptoEncryptFn>("ngtcp2_crypto_encrypt", hooked_encrypt, &ENCRYPT_HOOK);
    install_first_available::<CryptoDecryptFn>("ngtcp2_crypto_decrypt", hooked_decrypt, &DECRYPT_HOOK);
}

pub fn uninstall() {
    if let Some(hook) = ENCRYPT_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = DECRYPT_HOOK.get() {
        unsafe { let _ = hook.disable(); }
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
        match unsafe { GenericDetour::<F>::new(target, detour) } {
            Ok(hook) => {
                if let Err(e) = unsafe { hook.enable() } {
                    crate::hooks::report_diagnostic(format!("failed to enable hook for {export} (via {module}): {e}"));
                    return;
                }
                let _ = slot.set(hook);
                crate::hooks::report_diagnostic(format!("hook installed and enabled: {export} (via {module})"));
            }
            Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for {export} (via {module}): {e}")),
        }
        return;
    }
    crate::hooks::report_diagnostic(format!(
        "{export}: none of the known ngtcp2 crypto-backend DLL names export this in this process, skipping"
    ));
}
