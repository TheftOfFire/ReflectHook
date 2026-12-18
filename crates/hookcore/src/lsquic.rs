//! Hooks lsquic's own use of BoringSSL's generic AEAD primitives --
//! `EVP_AEAD_CTX_seal`/`EVP_AEAD_CTX_open` -- directly. Unlike every
//! other QUIC stack this project hooks, lsquic's legacy gQUIC code
//! calls these BoringSSL functions straight from its own
//! `lsquic_enc_sess_ietf.c` (confirmed by direct source read: the seal
//! call sits at roughly line 2221, the open call at roughly line 2459),
//! which is also why lsquic specifically requires BoringSSL rather than
//! plain OpenSSL (`SSL_set_quic_tls_cbs`, OpenSSL 3.5+'s otherwise-
//! equivalent QUIC TLS callback API, doesn't give lsquic's gQUIC path
//! anything it can call this way) -- confirmed live: the OpenSSL
//! `LSQUIC_LIBSSL=OPENSSL` CMake path was tried first and abandoned for
//! exactly this reason.
//!
//! ```c
//! int EVP_AEAD_CTX_seal(const EVP_AEAD_CTX *ctx, uint8_t *out,
//!     size_t *out_len, size_t max_out_len, const uint8_t *nonce,
//!     size_t nonce_len, const uint8_t *in, size_t in_len,
//!     const uint8_t *ad, size_t ad_len);
//! int EVP_AEAD_CTX_open(const EVP_AEAD_CTX *ctx, uint8_t *out,
//!     size_t *out_len, size_t max_out_len, const uint8_t *nonce,
//!     size_t nonce_len, const uint8_t *in, size_t in_len,
//!     const uint8_t *ad, size_t ad_len);
//! ```
//! Both return `1` on success, `0` on failure -- standard BoringSSL/
//! OpenSSL `EVP_*` convention (NOT the "0 is success" convention
//! `ngtcp2_crypto_encrypt`/`_decrypt` use).
//!
//! **Discovery**: no DLL export lookup is possible here -- this
//! project's own from-source Windows build of lsquic (MinGW, no
//! vcpkg/MSVC available on this machine; see `tools/signature-pipeline/
//! check_lsquic_build.py`) links BoringSSL as a static library into
//! `http_server.exe`/`http_client.exe` directly, and neither binary was
//! built with `--export-all-symbols` -- confirmed via `objdump -p`,
//! neither has a PE export directory at all. `nm` on the built
//! binaries still sees both functions by name (confirmed: `nm
//! http_server.exe | grep EVP_AEAD_CTX_`), since GCC/MinGW leaves a
//! COFF symbol table in a non-stripped binary even though that is a
//! *different* table from the PE export directory `GetProcAddress`
//! walks -- so the RVA was read directly from `nm`'s own output
//! (absolute VA minus the fixed `0x140000000` image base, confirmed via
//! `objdump -p`) rather than resolved live, the same "own-fixture,
//! mechanical, no live RE" category as `go_tls.rs`'s DWARF-derived
//! offsets. Both RVAs are per-binary (`http_server.exe`/
//! `http_client.exe` link different object sets, so the same function
//! lands at a different address in each), confirmed by reading both
//! binaries' symbol tables directly -- but byte-for-byte identical
//! prologues in both (confirmed via `objdump -d` on both), since it is
//! the exact same compiled object code from `libcrypto.a` either way;
//! one shared prologue-prefix signature is used to validate every
//! `KnownBuild` entry's RVA before trusting it, same "never trust a
//! signature blind" rule as `quic_aead.rs`.
//!
//! **Direction depends on which binary is hooked, not on the function**:
//! `EVP_AEAD_CTX_seal` always encrypts *this process's own outgoing*
//! packet and `EVP_AEAD_CTX_open` always decrypts *this process's own
//! incoming* one, but which wire direction that corresponds to flips
//! with the binary's fixed protocol role -- `http_client.exe` only ever
//! seals client-to-server bytes and opens server-to-client ones;
//! `http_server.exe` is the exact opposite. Each `KnownBuild` entry
//! carries its own `seal_direction`/`open_direction` rather than this
//! module assuming one universal mapping.
//!
//! **Growth/shrink policy differs by direction, and asymmetrically from
//! every other QUIC stack this project covers**:
//! - **Encrypt (`seal`)**: same "no growth headroom" limitation as
//!   `ngtcp2.rs`'s/`neqo.rs`'s own encrypt sides, confirmed the same way
//!   (direct source read, not assumed): `lsquic_enc_sess_ietf.c`
//!   precomputes a fixed packet buffer size *before* calling `seal`
//!   (`assert(out_sz == dst_sz - header_sz); packet_out->po_enc_data_sz
//!   = dst_sz;`) -- growing the plaintext here would grow the resulting
//!   ciphertext past that already-committed size and trip that assert.
//!   Growth beyond the original `in_len` is declined with a
//!   diagnostic; a shrink is zero-padded back out to `in_len` (real,
//!   valid QUIC PADDING, RFC 9000 S19.1, not a hack) so the real call
//!   still encrypts exactly as many bytes as the caller committed to --
//!   identical reasoning and identical fix shape to `ngtcp2.rs`'s own
//!   `hooked_encrypt`.
//! - **Decrypt (`open`)**: architecturally BETTER than every other QUIC
//!   decrypt hook in this project for SHRINK specifically
//!   (`ngtcp2.rs`/`neqo.rs`/`rustls_quic.rs`/`quic_go.rs` all need a
//!   zero-pad shrink hack because their caller trusts a *separately
//!   computed* length, not what the AEAD call itself reports) --
//!   confirmed by direct source read: `lsquic_enc_sess_ietf.c`'s
//!   decrypt path does `packet_in->pi_data_sz = packet_in->
//!   pi_header_sz + out_sz;`, genuinely using `EVP_AEAD_CTX_open`'s own
//!   real `*out_len` output, so a shrink applies with no padding hack
//!   at all -- `*out_len` is simply overwritten with the real edited
//!   length after the real call returns.
//!
//!   **Growth is a DIFFERENT story, corrected after live testing**: an
//!   earlier version of this doc comment claimed growth works cleanly
//!   here "up to the real `max_out_len` the caller already allocated,"
//!   reasoning from the mechanism alone without having actually tried
//!   it. Confirmed live against this project's own fixture that this
//!   was true in theory but not in practice: `max_out_len` in a real
//!   call is itself sized to the original plaintext length plus the
//!   AEAD tag, with no extra slack for a bigger plaintext -- a real
//!   growth attempt was correctly declined with "edit (143 bytes)
//!   exceeds available capacity (132 bytes)," the exact same practical
//!   outcome as `seal`'s own decline, just reached through a different
//!   code path (a capacity check here vs. an assert there). The
//!   mechanism really is cleaner (no out-of-band length to desync,
//!   ever) -- it just doesn't translate into actual growth headroom
//!   with this real caller. Shrink and same-length edits are
//!   unaffected by this and both confirmed working cleanly live.
//!
//! **Scope note**: this is lsquic's own `bin/http_server.c`/
//! `http_client.c` fixture (no real-world Windows lsquic client/server
//! exists to target -- same precedent as `mbedtls.rs`/`wolfssl.rs`),
//! and genuinely untagged -- `QuicImpl` (the UI length-lock added for
//! `ngtcp2.rs`/`neqo.rs`'s shared encrypt-side limitation) was
//! deliberately scoped to those two stacks only, so this module uses
//! the plain `capture_and_maybe_edit`/`report_edit_outcome`, not the
//! `_quic_impl` variants.
//!
//! **Request-direction (`ClientToServer`) marker testing: a real
//! fixture limitation, not a hookcore gap**. `seal`/`open` are the
//! exact same functions regardless of which wire direction they're
//! serving -- both are already proven working (grow decline, shrink,
//! same-length) via the response direction, which exercises `seal` on
//! the server and `open` on the client. Confirming the identical
//! mechanism on a REQUEST body specifically needs `http_client`'s
//! `-M POST -P <file>` support, but this fixture's bare-bones
//! `http_server.c` doesn't cleanly handle POST to a plain static path
//! -- confirmed live: it logged `GET request could not be parsed`
//! followed by `cannot open (null) for reading`, a genuine limitation
//! of this specific test tool's own minimal HTTP handling (it expects
//! POST only for its own CGI-style endpoints, which need a Perl CGI
//! setup not present here), not anything to do with hookcore's own
//! capture/edit logic. `DATA source=Quic direction=ClientToServer`
//! captures ARE confirmed firing correctly throughout every test (the
//! real GET requests' own QUIC packets) -- just without a literal
//! marker inside them to transform (request paths/headers are QPACK-
//! compressed, same reason no QUIC stack in this project can put a
//! marker there either).
//!
//! **Connection identity**: same known limitation and same fix as
//! `ngtcp2.rs` -- `EVP_AEAD_CTX` carries no connection-identifying state
//! of its own, so this is keyed by `thread_last_socket()` (the real UDP
//! socket, set by `udp.rs`'s hooks immediately before/after this call
//! on the same thread), with `mark_tls_wrapped_socket` called the first
//! time each socket is seen -- the same fix for the shared
//! `PlainSocket`-duplicate-capture gap `ngtcp2.rs`/`rustls_quic.rs`/
//! `quic_go.rs` all needed, applied here from the start rather than
//! found as a fourth instance of the same bug. Falls back to `ctx`'s
//! own address if no socket has been seen yet on this thread.

use crate::staticssl::{safe_read, ReadProcessMemoryFn, RtlLookupFunctionEntryFn};
use retour::GenericDetour;
use shared::{Direction, Source};
use std::ffi::c_void;
use std::sync::OnceLock;
use windows::core::PCSTR;
use windows::Win32::System::LibraryLoader::GetModuleHandleA;

type SealFn = unsafe extern "system" fn(
    ctx: *const c_void,
    out: *mut u8,
    out_len: *mut usize,
    max_out_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    r#in: *const u8,
    in_len: usize,
    ad: *const u8,
    ad_len: usize,
) -> i32;

type OpenFn = SealFn;

#[derive(serde::Deserialize)]
struct KnownBuild {
    label: String,
    #[serde(with = "crate::signatures::hex_usize")]
    seal_rva: usize,
    #[serde(with = "crate::signatures::hex_usize")]
    open_rva: usize,
    seal_direction: Direction,
    open_direction: Direction,
}

/// RVAs read directly from `nm`/`objdump -p` against this project's own
/// from-source lsquic build (see module doc) -- mechanical, not RE'd.
/// `image_base` for both is the fixed MinGW default `0x140000000`
/// (confirmed via `objdump -p`, both binaries), already subtracted out.
static KNOWN_BUILDS: std::sync::LazyLock<Vec<KnownBuild>> = std::sync::LazyLock::new(|| {
    crate::signatures::load("lsquic", include_str!("../../../signatures/lsquic.json"))
});

/// First ~30 bytes of `EVP_AEAD_CTX_seal`'s real prologue, confirmed
/// byte-identical across both `KNOWN_BUILDS` entries via `objdump -d`
/// (same compiled object code from `libcrypto.a` either way -- see
/// module doc).
const SEAL_PREFIX: &[u8] = &[
    0x41, 0x56, 0x55, 0x57, 0x56, 0x53, 0x48, 0x81, 0xec, 0xa0, 0x00, 0x00, 0x00, 0x4c, 0x8b, 0x94, 0x24, 0x08, 0x01,
    0x00, 0x00, 0x48, 0x8b, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00, 0x48,
];

/// Same as `SEAL_PREFIX`, for `EVP_AEAD_CTX_open`.
const OPEN_PREFIX: &[u8] = &[
    0x57, 0x56, 0x53, 0x48, 0x81, 0xec, 0xb0, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x84, 0x24, 0x08, 0x01, 0x00, 0x00, 0x48,
    0x89, 0xd6, 0x0f, 0xb6, 0x91, 0x38, 0x02, 0x00, 0x00, 0x4c, 0x89,
];

static SEAL_HOOK: OnceLock<GenericDetour<SealFn>> = OnceLock::new();
static OPEN_HOOK: OnceLock<GenericDetour<OpenFn>> = OnceLock::new();
static SEAL_DIRECTION: OnceLock<Direction> = OnceLock::new();
static OPEN_DIRECTION: OnceLock<Direction> = OnceLock::new();

fn identity_key(ctx: *const c_void) -> usize {
    match crate::hooks::thread_last_socket() {
        Some(s) => {
            crate::hooks::mark_tls_wrapped_socket(s.0 as usize);
            s.0 as usize
        }
        None => ctx as usize,
    }
}

/// Encrypt direction. The real call always encrypts whatever `in`
/// points at when it runs, so an edit has to land in that buffer
/// *before* calling through -- same approach as `ngtcp2.rs`'s own
/// `hooked_encrypt` and for the identical reason (no out-length
/// parameter exists here to report a changed size through on this
/// side; `out_len` reports the real *ciphertext* length, which this
/// module leaves alone).
unsafe extern "system" fn hooked_seal(
    ctx: *const c_void,
    out: *mut u8,
    out_len: *mut usize,
    max_out_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    r#in: *const u8,
    in_len: usize,
    ad: *const u8,
    ad_len: usize,
) -> i32 {
    if r#in.is_null() || in_len == 0 {
        return crate::hooks::wait_for_hook(&SEAL_HOOK)
            .call(ctx, out, out_len, max_out_len, nonce, nonce_len, r#in, in_len, ad, ad_len);
    }
    let direction = *SEAL_DIRECTION.get().unwrap_or(&Direction::ClientToServer);
    let original = std::slice::from_raw_parts(r#in, in_len).to_vec();
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key(ctx));
    let Some(edited) = crate::hooks::capture_and_maybe_edit(connection_seq, chunk_seq, direction, Source::Quic, original, order_guard)
    else {
        return crate::hooks::wait_for_hook(&SEAL_HOOK)
            .call(ctx, out, out_len, max_out_len, nonce, nonce_len, r#in, in_len, ad, ad_len);
    };
    if edited.len() > in_len {
        crate::hooks::report_diagnostic(format!(
            "lsquic EVP_AEAD_CTX_seal: edit ({} bytes) exceeds original plaintext capacity ({in_len} bytes) -- declining rather than growing",
            edited.len()
        ));
        return crate::hooks::wait_for_hook(&SEAL_HOOK)
            .call(ctx, out, out_len, max_out_len, nonce, nonce_len, r#in, in_len, ad, ad_len);
    }
    let in_mut = r#in as *mut u8;
    let shrunk = edited.len() != in_len;
    std::ptr::copy_nonoverlapping(edited.as_ptr(), in_mut, edited.len());
    if shrunk {
        // Real, valid QUIC PADDING (RFC 9000 S19.1) filling the gap --
        // `in_len` itself must stay unchanged, same reasoning as
        // `ngtcp2.rs`'s own `hooked_encrypt`.
        std::ptr::write_bytes(in_mut.add(edited.len()), 0, in_len - edited.len());
    }
    let ret =
        crate::hooks::wait_for_hook(&SEAL_HOOK).call(ctx, out, out_len, max_out_len, nonce, nonce_len, r#in, in_len, ad, ad_len);
    if shrunk && ret == 1 {
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, direction, Source::Quic, edited);
    }
    ret
}

/// Decrypt direction. The real call always runs first (decryption
/// happens in place into `out`), then `*out_len` is trusted for the
/// real plaintext length -- unlike every other QUIC decrypt hook in
/// this project, lsquic's own caller genuinely respects whatever this
/// reports (see module doc), so both growth (bounded by the real
/// `max_out_len`) and shrink apply cleanly with no padding hack.
unsafe extern "system" fn hooked_open(
    ctx: *const c_void,
    out: *mut u8,
    out_len: *mut usize,
    max_out_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    r#in: *const u8,
    in_len: usize,
    ad: *const u8,
    ad_len: usize,
) -> i32 {
    let ret =
        crate::hooks::wait_for_hook(&OPEN_HOOK).call(ctx, out, out_len, max_out_len, nonce, nonce_len, r#in, in_len, ad, ad_len);
    if ret != 1 || out.is_null() || out_len.is_null() {
        return ret;
    }
    let real_len = *out_len;
    if real_len == 0 {
        return ret;
    }
    let direction = *OPEN_DIRECTION.get().unwrap_or(&Direction::ServerToClient);
    let original = std::slice::from_raw_parts(out, real_len).to_vec();
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key(ctx));
    let Some(edited) = crate::hooks::capture_and_maybe_edit(connection_seq, chunk_seq, direction, Source::Quic, original, order_guard)
    else {
        return ret;
    };
    let capacity = max_out_len;
    if edited.len() > capacity {
        crate::hooks::report_diagnostic(format!(
            "lsquic EVP_AEAD_CTX_open: edit ({} bytes) exceeds available capacity ({capacity} bytes) -- declining rather than truncating",
            edited.len()
        ));
        return ret;
    }
    let written = edited.len();
    std::ptr::copy_nonoverlapping(edited.as_ptr(), out, written);
    *out_len = written;
    if written != real_len {
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, direction, Source::Quic, edited);
    }
    ret
}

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

pub fn install() {
    let main_base = unsafe {
        match GetModuleHandleA(PCSTR::null()) {
            Ok(h) if !h.is_invalid() => Some(h.0 as usize),
            _ => None,
        }
    };
    let Some(base) = main_base else {
        return;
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
        let seal_addr = base + build.seal_rva;
        let open_addr = base + build.open_rva;
        if !validated(read_fn, lookup_fn, seal_addr, SEAL_PREFIX) || !validated(read_fn, lookup_fn, open_addr, OPEN_PREFIX) {
            continue;
        }
        let seal_fn: SealFn = unsafe { std::mem::transmute(seal_addr as *const c_void) };
        let open_fn: OpenFn = unsafe { std::mem::transmute(open_addr as *const c_void) };
        let _ = SEAL_DIRECTION.set(build.seal_direction);
        let _ = OPEN_DIRECTION.set(build.open_direction);
        install_at(seal_fn, hooked_seal, &SEAL_HOOK, "EVP_AEAD_CTX_seal", &build.label);
        install_at(open_fn, hooked_open, &OPEN_HOOK, "EVP_AEAD_CTX_open", &build.label);
        return;
    }
    crate::hooks::report_diagnostic(
        "lsquic: no known build's EVP_AEAD_CTX_seal/open RVAs validated against this process -- skipping".to_string(),
    );
}

fn install_at<F>(target: F, detour: F, slot: &OnceLock<GenericDetour<F>>, export_label: &str, build_label: &str)
where
    F: retour::Function + Copy,
{
    match unsafe { GenericDetour::<F>::new(target, detour) } {
        Ok(hook) => {
            if let Err(e) = unsafe { hook.enable() } {
                crate::hooks::report_diagnostic(format!("lsquic: failed to enable hook for {export_label} (build {build_label}): {e}"));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!("lsquic: hook installed and enabled: {export_label} (build {build_label})"));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!("lsquic: failed to create detour for {export_label} (build {build_label}): {e}"))
        }
    }
}

pub fn uninstall() {
    if let Some(hook) = SEAL_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = OPEN_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
}

/// The signature table now lives in `signatures/lsquic.json`: this fails
/// the build if that file stops parsing (the loader would otherwise
/// quietly yield an empty table) or loses a known entry.
#[cfg(test)]
mod signature_data_tests {
    #[allow(unused_imports)]
    use super::*;

    #[test]
    fn known_signatures_load_from_json() {
    // at least: the signature pipeline appends new entries, so never pin the exact count
    assert!(KNOWN_BUILDS.len() >= 4);
    let b = &KNOWN_BUILDS[0];
    assert_eq!((b.seal_rva, b.open_rva), (0x1c4610, 0x2291b0));
    assert_eq!((b.seal_direction, b.open_direction), (Direction::ServerToClient, Direction::ClientToServer));
    }
}
