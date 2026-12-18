//! Hooks rustls's QUIC packet-protection API (`rustls::quic::PacketKey`,
//! RFC 9001) for an app using a standalone Rust QUIC stack (`quinn`/
//! `quinn-proto`), as opposed to Chromium's C++ QUICHE implementation
//! already covered by `quic_aead.rs`. A genuinely separate call path from
//! this project's existing TCP-side rustls hooks (`rustls.rs`): confirmed
//! live 2026-11-16 that none of the existing `MessageEncrypter`/
//! `MessageDecrypter`-trait-based TCP signatures fire for QUIC traffic at
//! all, even though they match-and-install cleanly in a QUIC-using
//! binary (the byte patterns are statically present, just never called)
//! -- quinn-proto's packet protection goes through a disjoint API
//! (`rustls::quic::PacketKey::{encrypt,decrypt}_in_place`), not the
//! TLS-record encrypters/decrypters at all.
//!
//! Unlike the TCP case, this one needed NO blind RE hunt: this project's
//! own release test fixtures (`h3-client.exe`/`h3-echo-server.exe`) kept
//! full Rust-mangled symbols (`nm`/`objdump` show the real demangled
//! function name directly), and the real Rust-level signature is public,
//! documented API in `rustls::quic` -- `fn decrypt_in_place<'a>(&self,
//! packet_number: u64, header: &[u8], payload: &'a mut [u8]) ->
//! Result<&'a [u8], Error>`. Confirmed by hand against the real
//! disassembly (Windows x64 calling convention): rcx=sret, rdx=self,
//! r8=packet_number (bswap'd for the big-endian nonce XOR -- a clean,
//! unambiguous tell that this really is the right function), r9=
//! header.ptr, stack args 5/6/7 (at entry_rsp+0x28/+0x30/+0x38) =
//! header.len/payload.ptr/payload.len. Same `tag@0=0xff` success-sentinel
//! convention as every other rustls hook in this project; on success,
//! `data_ptr@0x08`=payload.ptr unchanged (decrypt is in-place) and
//! `len@0x10`=payload.len-16 (the AEAD tag is always exactly 16 bytes for
//! both GCM and ChaCha20Poly1305, stripped from the end) -- much simpler
//! than the TLS-record case, no inner ContentType scan needed at all
//! (QUIC has its own frame structure, not TLS's).
//!
//! **Connection identity, a real known limitation**: keyed directly by
//! `self` (the `PacketKey` object's own address) for now, not by a more
//! stable owner the way `quic_aead.rs` tracks Chromium's decrypter/
//! encrypter rotation via `DECRYPTER_OWNER`/`ENCRYPTER_OWNER`. QUIC key
//! updates (RFC 9001 Section 6) would rotate this object and could split
//! a connection's traffic across Connections-panel entries -- the same
//! modest UX gap rustls's TCP side had before being fixed (see
//! `future_tls_stack_targets.md`'s "connection-entry UX gap" entry) --
//! not yet revisited here; a short-lived test connection with no key
//! update never hits this.
//!
//! Fed into the engine with `Source::Quic`, the exact same tag
//! `quic_aead.rs` uses for Chromium's QUIC -- QUIC's wire format (frame
//! parsing, STREAM/HTTP-3/QPACK demuxing) is protocol-standardized, not
//! implementation-specific, so the engine's existing QUIC decoder should
//! need no changes to also handle quinn-produced traffic once it's fed
//! correctly-decrypted packet payloads.
//!
//! Encrypt direction (`PacketKey::encrypt_in_place`) wired as well, see
//! `hooked_encrypt_in_place`'s own doc comment for its own real
//! differences from decrypt (edit-before-call, no growth headroom).

use crate::hooks::capture_and_maybe_edit;
use retour::GenericDetour;
use shared::{Direction, Source};
use std::sync::OnceLock;

/// Same identity-key resolution both `hooked_encrypt_in_place_core` and
/// `hooked_decrypt_in_place_core` already used inline -- pulled out into
/// one place to carry the real fix found live 2026-12-08 testing the
/// sibling `ngtcp2.rs` module against real HTTP/3 traffic: every one of
/// THIS module's own captures was ALSO showing up as duplicate raw
/// `PlainSocket` noise via `udp.rs`'s `sendto`/`recvfrom` hooks, because
/// this module (like `quic_go.rs`) never actually called
/// `mark_tls_wrapped_socket` the way every other TLS/QUIC hook in this
/// project does (`quic_aead.rs`, Chromium's own QUIC, already did) --
/// a real, previously-undiscovered gap, not something `thread_last_socket`
/// itself was ever missing.
fn resolve_identity_key(self_ptr: *mut core::ffi::c_void) -> usize {
    match crate::hooks::thread_last_socket() {
        Some(s) => {
            crate::hooks::mark_tls_wrapped_socket(s.0 as usize);
            s.0 as usize
        }
        None => self_ptr as usize,
    }
}

type DecryptInPlaceFn = unsafe extern "system" fn(
    *mut u8,                // rcx: sret -- Result<&[u8], Error> output. tag@0=0xff success, data_ptr@8, len@0x10
    *mut core::ffi::c_void, // rdx: &self (ring::quic::PacketKey)
    u64,                    // r8: packet_number
    *const u8,              // r9: header.ptr
    u64,                    // stack arg 5: header.len
    *mut u8,                // stack arg 6: payload.ptr
    u64,                    // stack arg 7: payload.len
);

static DECRYPT_HOOK_RING: OnceLock<GenericDetour<DecryptInPlaceFn>> = OnceLock::new();
static DECRYPT_HOOK_AWS_LC_RS: OnceLock<GenericDetour<DecryptInPlaceFn>> = OnceLock::new();

// Extracted from this project's own `h3-client.exe`/`h3-echo-server.exe`
// release builds via `nm`/`objdump` (real demangled symbol:
// `<rustls::crypto::ring::quic::PacketKey as rustls::quic::PacketKey>::decrypt_in_place`),
// confirmed byte-exact and stable: no relocation-dependent bytes in this
// range at all (the `movabs` immediate is the fixed constant
// 0xff00000000000000, not an address), so no wildcarding needed.

// Sibling symbol `<rustls::crypto::aws_lc_rs::quic::PacketKey as
// rustls::quic::PacketKey>::decrypt_in_place` -- same extraction method,
// same real argument mapping and output struct layout confirmed by hand
// (same `bswap` tell, same `tag@0=0xff`/`data_ptr@8`/`len@0x10`
// convention), just a genuinely different prologue/register allocation
// from `ring`'s version -- re-derived fresh, not templated from it.
// `rustls`'s default `CryptoProvider` is `aws_lc_rs`, not `ring` --
// this is the backend most REAL (non-this-project's-own-fixture) quinn
// apps are actually likely to use.

type EncryptInPlaceFn = unsafe extern "system" fn(
    *mut u8,                // rcx: sret -- Result<Tag, Error> output. tag@0=0xff success (16-byte AEAD tag @ offset 1) / 0x07 failure
    *mut core::ffi::c_void, // rdx: &self (ring::quic::PacketKey)
    u64,                    // r8: packet_number
    *const u8,              // r9: header.ptr
    u64,                    // stack arg 5: header.len
    *mut u8,                // stack arg 6: payload.ptr
    u64,                    // stack arg 7: payload.len
);

static ENCRYPT_HOOK_RING: OnceLock<GenericDetour<EncryptInPlaceFn>> = OnceLock::new();
static ENCRYPT_HOOK_AWS_LC_RS: OnceLock<GenericDetour<EncryptInPlaceFn>> = OnceLock::new();

// Same extraction method as the decrypt signature above, from the
// sibling symbol `<rustls::crypto::ring::quic::PacketKey as
// rustls::quic::PacketKey>::encrypt_in_place`. Register allocation
// differs slightly from decrypt_in_place (different scratch registers,
// same real argument mapping -- rcx=sret, rdx=self, r8=packet_number,
// r9=header.ptr), but the same fixed `movabs` nonce-mask constant
// anchors it just as reliably, no wildcarding needed here either.

// Sibling symbol `<rustls::crypto::aws_lc_rs::quic::PacketKey as
// rustls::quic::PacketKey>::encrypt_in_place`. Confirmed live by reading
// the full disassembly through its real AEAD call
// (`aws_lc_0_46_0_EVP_AEAD_CTX_seal_scatter`, AWS-LC's own C function --
// about as strong a "this is really it" confirmation as exists) and its
// tail (`movdqu %xmm0,0x1(%rsi)` then `mov $0xff,%al` -- the identical
// tag@0/Tag@offset-1 struct `ring`'s version uses). Visibly more complex
// than `ring`'s: has an early "payload too large" bounds check
// (`cmp 0x10(%rcx),%r10; jbe <fast path>`) before the real work even
// starts, and uses XMM registers for part of the nonce construction --
// anchored on just that fixed, fully-deterministic early section (prologue
// through the `jbe`), which is already distinctive on its own without
// needing to reach the `movabs` constant used elsewhere.

/// Request direction: unlike decrypt, the real call does the encryption
/// *using whatever's already in the payload buffer* -- so an edit has to
/// be applied *before* calling through, same reasoning as every other
/// encrypt-direction hook in this project. Same-length or shrinking
/// edits only for now: unlike decrypt's 16-byte AEAD-tag trailer slack,
/// there's no known-safe headroom to grow into here (the caller sizes
/// this buffer for exactly `payload_len`, with the tag appended
/// separately by the caller afterward using the returned `Tag` value) --
/// declined with a diagnostic rather than guessed at, matching this
/// project's established conservative default for uncertain
/// request-side growth (e.g. rustls TCP's own `rustls_request_growth_blocked`).
unsafe fn hooked_encrypt_in_place_core(
    hook: &'static OnceLock<GenericDetour<EncryptInPlaceFn>>,
    sret: *mut u8,
    self_ptr: *mut core::ffi::c_void,
    packet_number: u64,
    header_ptr: *const u8,
    header_len: u64,
    payload_ptr: *mut u8,
    payload_len: u64,
) {
    if payload_ptr.is_null() || payload_len == 0 {
        crate::hooks::wait_for_hook(hook).call(sret, self_ptr, packet_number, header_ptr, header_len, payload_ptr, payload_len);
        return;
    }
    let original = std::slice::from_raw_parts(payload_ptr, payload_len as usize).to_vec();
    // Identity fix, same shape as the TCP "connection-entry UX gap" fix:
    // key by the real UDP socket handle instead of the rotating
    // `PacketKey` object's own address, so a connection's traffic stays
    // under one stable identity across QUIC encryption-level transitions
    // (Initial -> Handshake -> 1-RTT) instead of each new key object
    // starting its own chunk-sequence counter from scratch (confirmed
    // live 2026-11-16: visibly out-of-order chunk numbers in the UI).
    // Needs `record_thread_socket` to actually fire for this socket,
    // which required extending it to udp.rs's sendto/recvfrom/
    // WSASendTo/WSARecvFrom hooks (previously TCP-only) -- same known
    // multi-connection-per-socket caveat `thread_last_socket`'s own doc
    // comment already documents for the TCP case applies here too, just
    // more likely in practice for a real QUIC server (many connections,
    // one socket) than this project's own simple test client. Also now
    // marks the socket TLS-wrapped -- see `resolve_identity_key`'s own
    // doc comment for the real duplicate-capture bug this fixes.
    let identity_key = resolve_identity_key(self_ptr);
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key);
    let Some(edited) =
        capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::Quic, original, order_guard)
    else {
        crate::hooks::wait_for_hook(hook).call(sret, self_ptr, packet_number, header_ptr, header_len, payload_ptr, payload_len);
        return;
    };
    if edited.len() as u64 > payload_len {
        crate::hooks::report_diagnostic(format!(
            "rustls QUIC encrypt: edit ({} bytes) exceeds original payload capacity ({payload_len} bytes) -- declining rather than growing",
            edited.len()
        ));
        crate::hooks::wait_for_hook(hook).call(sret, self_ptr, packet_number, header_ptr, header_len, payload_ptr, payload_len);
        return;
    }
    let shrunk = edited.len() as u64 != payload_len;
    std::ptr::copy_nonoverlapping(edited.as_ptr(), payload_ptr, edited.len());
    if shrunk {
        // Real fix for a shrink confirmed live 2026-11-16 to otherwise
        // break the connection: `payload_len` is NOT ours to change here
        // the way decrypt's own reported length is. By the time this
        // function runs, quinn-proto has already committed the outer
        // QUIC packet's own length field (built before encryption, not
        // knowing an edit would shrink the content) -- passing a
        // genuinely shorter length through to the real call encrypts
        // fewer bytes than the packet header already promised, and the
        // receiver, trusting that header, tries to decrypt a payload
        // size that no longer matches what's really there.
        //
        // QUIC has a native way to represent "fewer real bytes than the
        // slot allows" without touching that commitment at all: a
        // PADDING frame is a single literal `0x00` byte, and any run of
        // them is valid, ignored filler (RFC 9000 §19.1). Zero-filling
        // the gap left by a shrink is exactly that -- real, valid QUIC
        // framing, not a hack -- so the length passed through to the
        // real call stays the ORIGINAL `payload_len`, unchanged.
        std::ptr::write_bytes(payload_ptr.add(edited.len()), 0, payload_len as usize - edited.len());
    }
    crate::hooks::wait_for_hook(hook).call(sret, self_ptr, packet_number, header_ptr, header_len, payload_ptr, payload_len);
    if shrunk {
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ClientToServer, Source::Quic, edited);
    }
}

unsafe extern "system" fn hooked_encrypt_in_place_ring(
    sret: *mut u8,
    self_ptr: *mut core::ffi::c_void,
    packet_number: u64,
    header_ptr: *const u8,
    header_len: u64,
    payload_ptr: *mut u8,
    payload_len: u64,
) {
    hooked_encrypt_in_place_core(&ENCRYPT_HOOK_RING, sret, self_ptr, packet_number, header_ptr, header_len, payload_ptr, payload_len)
}

unsafe extern "system" fn hooked_encrypt_in_place_aws_lc_rs(
    sret: *mut u8,
    self_ptr: *mut core::ffi::c_void,
    packet_number: u64,
    header_ptr: *const u8,
    header_len: u64,
    payload_ptr: *mut u8,
    payload_len: u64,
) {
    hooked_encrypt_in_place_core(&ENCRYPT_HOOK_AWS_LC_RS, sret, self_ptr, packet_number, header_ptr, header_len, payload_ptr, payload_len)
}

unsafe fn hooked_decrypt_in_place_core(
    hook: &'static OnceLock<GenericDetour<DecryptInPlaceFn>>,
    sret: *mut u8,
    self_ptr: *mut core::ffi::c_void,
    packet_number: u64,
    header_ptr: *const u8,
    header_len: u64,
    payload_ptr: *mut u8,
    payload_len: u64,
) {
    crate::hooks::wait_for_hook(hook).call(sret, self_ptr, packet_number, header_ptr, header_len, payload_ptr, payload_len);
    if *sret != 0xFF {
        return;
    }
    let data_ptr = *(sret.add(0x08) as *const *mut u8);
    let len = *(sret.add(0x10) as *const u64) as usize;
    if data_ptr.is_null() || len == 0 {
        return;
    }
    let original = std::slice::from_raw_parts(data_ptr, len).to_vec();
    let identity_key = resolve_identity_key(self_ptr);
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key);
    let Some(edited) =
        capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::Quic, original.clone(), order_guard)
    else {
        return;
    };
    if edited != original {
        fn hex(b: &[u8]) -> String {
            b.iter().map(|x| format!("{x:02x}")).collect()
        }
        crate::hooks::report_diagnostic(format!(
            "rustls QUIC decrypt edit: payload_len={payload_len} len={len} original_len={} edited_len={} original={} edited={}",
            original.len(),
            edited.len(),
            hex(&original),
            hex(&edited)
        ));
    }
    // Shrinking always safe: `reencode_quic_frames` rebuilds the WHOLE
    // packet payload contiguously (every frame, not just the edited
    // one), so a shorter result is already a complete, correctly-laid-
    // out blob -- nothing to shift, nothing left misaligned.
    //
    // Growing has real headroom available, same trick this project
    // already uses for `decrypt_incoming`'s own trailer slack:
    // `payload_len` (the ORIGINAL ciphertext length, before decrypt
    // stripped the 16-byte AEAD tag)
    // is the true physical buffer size. The tag's own 16 bytes, at the
    // tail, are no longer needed once decryption's integrity check has
    // already passed inside the real call -- safe to write into. This
    // gives up to 16 bytes of real growth room, beyond which there is
    // no more guaranteed-safe space (anything past `payload_len` could
    // belong to a coalesced subsequent packet/frame in the same
    // datagram) -- declined with a diagnostic rather than silently
    // truncated, which is what corrupted the connection before this
    // fix (confirmed live 2026-11-16: a same-length-looking edit grew
    // by 1 byte due to a since-fixed engine-side re-encoding quirk,
    // got silently truncated back to `len`, and clobbered a real
    // trailing byte needed to correctly frame what followed).
    let capacity = payload_len as usize;
    if edited.len() > capacity {
        crate::hooks::report_diagnostic(format!(
            "rustls QUIC decrypt: edit ({} bytes) exceeds available capacity ({capacity} bytes, original {len} + 16-byte tag slack) -- declining rather than truncating",
            edited.len()
        ));
        return;
    }
    let written = edited.len();
    std::ptr::copy_nonoverlapping(edited.as_ptr(), data_ptr, written);
    if written != len {
        *(sret.add(0x10) as *mut u64) = written as u64;
    }
    if edited.len() > len {
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ServerToClient, Source::Quic, edited.clone());
    }
}

unsafe extern "system" fn hooked_decrypt_in_place_ring(
    sret: *mut u8,
    self_ptr: *mut core::ffi::c_void,
    packet_number: u64,
    header_ptr: *const u8,
    header_len: u64,
    payload_ptr: *mut u8,
    payload_len: u64,
) {
    hooked_decrypt_in_place_core(&DECRYPT_HOOK_RING, sret, self_ptr, packet_number, header_ptr, header_len, payload_ptr, payload_len)
}

unsafe extern "system" fn hooked_decrypt_in_place_aws_lc_rs(
    sret: *mut u8,
    self_ptr: *mut core::ffi::c_void,
    packet_number: u64,
    header_ptr: *const u8,
    header_len: u64,
    payload_ptr: *mut u8,
    payload_len: u64,
) {
    hooked_decrypt_in_place_core(&DECRYPT_HOOK_AWS_LC_RS, sret, self_ptr, packet_number, header_ptr, header_len, payload_ptr, payload_len)
}

/// Shared installer for one (signature, hook-slot, detour-fn) combo --
/// tried once per crypto backend per direction (4 calls total: {ring,
/// aws_lc_rs} x {decrypt, encrypt}). Only one backend will ever actually
/// be the real `CryptoProvider` a given process installed, so exactly one
/// of each direction's two attempts is expected to match in practice; the
/// other fails the signature scan harmlessly, same as this project's
/// established multi-signature-attempt pattern elsewhere (e.g.
/// `rustls.rs`'s own TLS1.2/1.3 x GCM/ChaCha20Poly1305 attempts).
#[derive(serde::Deserialize)]
struct KnownSignature {
    label: String,
    decrypt_ring: String,
    decrypt_aws_lc_rs: String,
    encrypt_ring: String,
    encrypt_aws_lc_rs: String,
}

static KNOWN_SIGNATURES: std::sync::LazyLock<Vec<KnownSignature>> = std::sync::LazyLock::new(|| {
    crate::signatures::load("rustls_quic", include_str!("../../../signatures/rustls_quic.json"))
});

fn install_one<F>(
    label: &str,
    read_fn: crate::staticssl::ReadProcessMemoryFn,
    lookup_fn: crate::staticssl::RtlLookupFunctionEntryFn,
    base: usize,
    executable_sections: &[(u32, u32)],
    signatures: impl Iterator<Item = (&'static str, &'static str)>,
    detour_fn: F,
    slot: &'static OnceLock<GenericDetour<F>>,
) where
    F: retour::Function + Copy,
{
    let Some((sig_label, addr)) = crate::staticssl::find_validated_any(read_fn, lookup_fn, base, executable_sections, signatures) else {
        crate::hooks::report_diagnostic(format!("rustls QUIC static scan: {label} signature did not match this process"));
        return;
    };
    crate::hooks::report_diagnostic(format!("rustls QUIC static scan: matched {label} via signature '{sig_label}', addr=0x{addr:x}"));
    let target: F = unsafe { std::mem::transmute_copy(&addr) };
    match unsafe { GenericDetour::<F>::new(target, detour_fn) } {
        Ok(hook) => match unsafe { hook.enable() } {
            Ok(()) => {
                let _ = slot.set(hook);
                crate::hooks::report_diagnostic(format!("hook installed and enabled: rustls QUIC {label}"));
            }
            Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for rustls QUIC {label}: {e}")),
        },
        Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for rustls QUIC {label}: {e}")),
    }
}

pub fn install() {
    let Some((read_fn, lookup_fn, base, executable_sections)) =
        crate::staticssl::resolve_main_module_executable_sections("rustls QUIC static scan")
    else {
        return;
    };

    install_one(
        "ring PacketKey::decrypt_in_place",
        read_fn,
        lookup_fn,
        base,
        &executable_sections,
        KNOWN_SIGNATURES.iter().map(|s| (s.label.as_str(), s.decrypt_ring.as_str())),
        hooked_decrypt_in_place_ring as DecryptInPlaceFn,
        &DECRYPT_HOOK_RING,
    );
    install_one(
        "aws_lc_rs PacketKey::decrypt_in_place",
        read_fn,
        lookup_fn,
        base,
        &executable_sections,
        KNOWN_SIGNATURES.iter().map(|s| (s.label.as_str(), s.decrypt_aws_lc_rs.as_str())),
        hooked_decrypt_in_place_aws_lc_rs as DecryptInPlaceFn,
        &DECRYPT_HOOK_AWS_LC_RS,
    );
    install_one(
        "ring PacketKey::encrypt_in_place",
        read_fn,
        lookup_fn,
        base,
        &executable_sections,
        KNOWN_SIGNATURES.iter().map(|s| (s.label.as_str(), s.encrypt_ring.as_str())),
        hooked_encrypt_in_place_ring as EncryptInPlaceFn,
        &ENCRYPT_HOOK_RING,
    );
    install_one(
        "aws_lc_rs PacketKey::encrypt_in_place",
        read_fn,
        lookup_fn,
        base,
        &executable_sections,
        KNOWN_SIGNATURES.iter().map(|s| (s.label.as_str(), s.encrypt_aws_lc_rs.as_str())),
        hooked_encrypt_in_place_aws_lc_rs as EncryptInPlaceFn,
        &ENCRYPT_HOOK_AWS_LC_RS,
    );
}

pub fn uninstall() {
    if let Some(hook) = DECRYPT_HOOK_RING.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = DECRYPT_HOOK_AWS_LC_RS.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = ENCRYPT_HOOK_RING.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = ENCRYPT_HOOK_AWS_LC_RS.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
}

/// The signature table lives in `signatures/rustls_quic.json`; the signature pipeline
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
        assert_eq!(KNOWN_SIGNATURES[0].label, "rustls-0.23.46-quic-x64");
        for sig in KNOWN_SIGNATURES.iter() {
        assert!(crate::signatures::is_valid_pattern(&sig.decrypt_ring), "decrypt_ring in {}", sig.label);
        assert!(crate::signatures::is_valid_pattern(&sig.decrypt_aws_lc_rs), "decrypt_aws_lc_rs in {}", sig.label);
        assert!(crate::signatures::is_valid_pattern(&sig.encrypt_ring), "encrypt_ring in {}", sig.label);
        assert!(crate::signatures::is_valid_pattern(&sig.encrypt_aws_lc_rs), "encrypt_aws_lc_rs in {}", sig.label);
        }
    }
}
