//! Hooks Firefox's native HTTP/3 stack: Mozilla's own `neqo` QUIC/TLS
//! implementation (`neqo_transport::crypto::CryptoDxState::{decrypt,
//! encrypt}`), statically linked into the monolithic `xul.dll` Gecko
//! library -- confirmed real target 2026-12-08: a stock, officially
//! installed Firefox (161.0.1, BuildID 20261130185826) making a real
//! HTTP/3 request to `cloudflare-quic.com` negotiates and uses this
//! path, decrypting real TLS 1.3 handshake content (`"GREASE is the
//! word"`, `"cloudflare-ech.com"` observed verbatim in the live-captured
//! plaintext) and real HTTP/3 response bytes end to end.
//!
//! **Discovery: zero blind disassembly needed to FIND the function** --
//! a first for any statically-linked, stripped Rust QUIC stack in this
//! project (even `rustls_quic.rs`'s own quinn case still needed `nm`/
//! `objdump` against this project's own release test fixture to read a
//! real symbol name off disk). Mozilla publishes real Breakpad debug
//! symbols for every shipped build on a PUBLIC server
//! (`symbols.mozilla.org`), keyed by a GUID+age "debug ID" read straight
//! out of `xul.dll`'s own PE CodeView debug directory (the same
//! RSDS-record extraction used for other vendors' symbol servers).
//! Mozilla's own `.sym` file for
//! the exact installed build is a ~800MB (156MB gzipped) Breakpad
//! symbol dump with REAL DEMANGLED RUST FUNCTION NAMES and their exact
//! RVAs -- `grep`-ing it for `neqo` immediately surfaces
//! `neqo_transport::crypto::CryptoDxState::decrypt`/`::encrypt` by name,
//! no Ghidra, no Frida tracing, no byte-pattern hunting required to
//! locate the right function at all.
//!
//! **Why live-Frida ABI verification was still necessary despite having
//! debug info naming the exact functions**: the breakpad symbol table's
//! demangled signature (reflecting debug info, which tracks the
//! pre-optimization MIR-level signature) shows both functions taking
//! `Range<usize>` as their header-boundary parameter --
//! `fn decrypt(&self, pn: u64, range: Range<usize>, buf: &mut [u8]) ->
//! Result<usize, Error>`, and the same shape for `encrypt`. Confirmed
//! live by attaching Frida to a running Firefox process and dumping
//! real register/stack-argument values against genuine HTTP/3 traffic:
//! `decrypt`'s actual COMPILED ABI only has SIX argument slots, not the
//! seven the full signature implies -- `range.start` is always
//! conceptually `0` for every real call observed (the header always
//! begins at byte `0` of the buffer handed to `decrypt`) and LLVM's
//! dead-argument elimination dropped it from the real generated code
//! entirely, something debug info does not reflect. `encrypt`, by
//! contrast, genuinely needs and uses both `range.start` and
//! `range.end` -- confirmed by observing a real coalesced Initial+
//! Handshake flight where the second packet's `range.start` was
//! non-zero (`range=[0x38..0x59]`, pointing partway into a shared send
//! buffer already containing a first packet). Trusting the debug-info
//! signature at face value without this live check would have cost one
//! phantom argument slot and silently misread every subsequent real
//! parameter. `encrypt`'s own output-struct semantics were verified the
//! same way (see `hooked_encrypt`'s doc comment below) rather than
//! assumed from `decrypt`'s.
//!
//! **This module's byte-pattern signatures are a LOCAL-BUILD
//! CONVENIENCE, not the real cross-build survival mechanism** -- unlike
//! `rustls_quic.rs`, where byte signatures are the ONLY option (quinn
//! apps ship no debug symbols at all), Firefox's real per-build
//! discovery path is "query `symbols.mozilla.org` for today's exact
//! build's RVA" (mechanical, see `check_neqo_build.py`), which is
//! reliable across every build Mozilla has ever shipped a symbol file
//! for. The byte patterns below let this hook install against THIS
//! session's one specific build without round-tripping the symbol
//! server on every process launch; they are NOT expected to survive to
//! a different Firefox build the way `rustls_quic.rs`'s signatures are
//! expected to survive across different quinn apps built from the same
//! crate version. Scanned against `xul.dll` specifically (not the main
//! module), since both functions live there, not in `firefox.exe`
//! itself.
//!
//! **Connection identity / `PlainSocket`-duplicate fix**: same shape and
//! same real bug already found and fixed this session in
//! `rustls_quic.rs`/`quic_go.rs`/`ngtcp2.rs` -- keyed by
//! `thread_last_socket()` (the real UDP socket), calling
//! `mark_tls_wrapped_socket()` so `udp.rs`'s own `sendto`/`recvfrom`/
//! `WSASendTo`/`WSARecvFrom` hooks suppress the redundant raw
//! `PlainSocket` view for traffic this hook already captures. Falls
//! back to `self`'s own address if no socket has been observed yet on
//! this thread.
//!
//! Fed into the engine with `Source::Quic`, the same tag every other
//! QUIC implementation in this project uses -- QUIC's wire format is
//! protocol-standardized, not implementation-specific, so the engine's
//! existing QUIC frame decoder needs no changes to also handle
//! neqo-produced traffic.

use crate::signature::Pattern;
use retour::GenericDetour;
use shared::{Direction, Source};
use std::sync::OnceLock;

/// `Result<usize, neqo_transport::Error>`'s own Rust-ABI return
/// convention for `decrypt` -- NOT the simple "high bit alone means
/// success" scheme this project's other Rust-ABI hooks use (e.g.
/// `rustls_quic.rs`'s `tag@0=0xff`): reading the real disassembly all
/// the way through shows EVERY path here, success and error alike,
/// tags the top bit (both `Err` variants like `0x8000000000000039`/
/// `0x8000000000000019`/`0x8000000000000040` AND the real success path
/// share it) -- the niche optimization covers the WHOLE enum, not just
/// an Ok/Err split, and the low bits are the compiler-assigned
/// discriminant for whichever specific variant. `0x4c` is the exact
/// discriminant the real success path (the one that falls through
/// after the inner AEAD call's own result tag is `0x19` -- its own,
/// unrelated enum -- and the anti-replay packet-number-window check
/// passes) writes, confirmed empirically: a live Frida probe against
/// real traffic initially misread this as the generic
/// `0x8000000000000000` because printing a `UInt64` via naive string
/// concatenation in Frida's QuickJS runtime silently rounds through a
/// JS `Number`, which cannot represent a value this large exactly --
/// `0x8000000000000000` and `0x800000000000004c` print as visually
/// identical garbled text at that precision. Confirmed for real only
/// once actual hookcore builds against live Firefox traffic showed the
/// strict `0x8000000000000000` check rejecting literally every one of
/// 12 consecutive genuine decrypts (plaintext never delivered to the
/// engine, zero `Source::Quic`/`ServerToClient` captures) -- fixed by
/// reading the disassembly through to find the real discriminant
/// rather than trusting the earlier imprecise print.
const OK_TAG: u64 = 0x8000_0000_0000_004c;

/// AEAD tag length QUIC always uses, for both AES-GCM and
/// ChaCha20-Poly1305 -- same fixed constant every other QUIC hook in
/// this project relies on (`rustls_quic.rs`, `ngtcp2.rs`).
const TAG_LEN: usize = 16;

// Extracted from this project's own currently-installed real Firefox
// 161.0.1 (`xul.dll`, BuildID 20261130185826) via plain `objdump`
// against the exact RVA Mozilla's own public symbol server reported for
// `neqo_transport::crypto::CryptoDxState::decrypt` -- see this module's
// own doc comment for why this is a local-build convenience, not a
// claimed-portable signature. Covers the prologue through the
// function's first external call (a shared bounds-check/panic-prep
// helper used by both `decrypt` and `encrypt`); that call's rel32
// displacement is wildcarded since it depends on both this function's
// own address and the callee's, either of which can shift between
// builds even with byte-identical source.
const DECRYPT_SIGNATURE: &str = "41 57 41 56 41 54 56 57 53 48 81 EC C8 00 00 00 4C 8B 7A 70 4D 85 FF 75 21 48 \
     B8 39 00 00 00 00 00 00 80 48 89 01 48 89 C8 48 81 C4 C8 00 00 00 5B 5F 5E 41 \
     5C 41 5E 41 5F C3 4C 89 C6 48 89 CB 48 8B BC 24 28 01 00 00 49 FF CF 48 B8 39 \
     00 00 00 00 00 00 80 48 8D 4C 24 40 48 89 01 49 89 D6 4D 89 CC E8 ?? ?? ?? ??";

// Same extraction method, `neqo_transport::crypto::CryptoDxState::encrypt`.
// A visibly different, longer prologue than `decrypt`'s (an inlined
// nonce-window/packet-number-reconstruction computation `decrypt`
// doesn't need), ending at the same shared external call `decrypt`'s
// own signature anchors on.
const ENCRYPT_SIGNATURE: &str = "41 57 41 56 41 55 41 54 56 57 53 48 81 EC C0 00 00 00 48 89 CE 48 8B 9C 24 30 \
     01 00 00 48 8B BC 24 20 01 00 00 31 C9 48 89 F8 4C 29 C8 48 0F 43 C8 48 89 C8 \
     48 F7 D8 48 01 D8 48 83 C0 F0 4C 8B 52 78 4C 39 D0 77 06 4C 8B 62 70 EB 37 49 \
     89 DB 49 29 CB 49 FF CA B9 7F 00 00 00 41 BE 7F 00 00 00 4D 0F BD F2 41 F7 D6 \
     49 83 C3 EF 49 0F BD CB 44 01 F1 FF C1 4C 8B 62 70 49 D3 EC 4C 89 62 70 48 89 \
     42 78 4D 85 E4 75 23 48 B8 39 00 00 00 00 00 00 80 48 89 06 48 89 F0 48 81 C4 \
     C0 00 00 00 5B 5F 5E 41 5C 41 5D 41 5E 41 5F C3 4D 89 CD 4D 89 C6 49 FF CC 48 \
     B8 39 00 00 00 00 00 00 80 48 8D 4C 24 40 48 89 01 49 89 D7 E8 ?? ?? ?? ??";

/// `decrypt(sret: *mut u64, self: *const CryptoDxState, pn: u64,
/// hdr_len: usize, buf_ptr: *mut u8, buf_len: usize)`. Six real ABI
/// slots -- see this module's own doc comment for why (the source-level
/// `Range<usize>` parameter's `start` field is dead-code-eliminated;
/// only `end`, i.e. the header length, survives into the real
/// generated code).
type DecryptFn =
    unsafe extern "system" fn(*mut u64, *const core::ffi::c_void, u64, usize, *mut u8, usize);

/// `encrypt(sret: *mut u64, self: *const CryptoDxState, pn: u64,
/// range_start: usize, range_end: usize, buf_ptr: *mut u8, buf_len:
/// usize)`. Seven real ABI slots -- unlike `decrypt`, both `Range`
/// fields are live here (confirmed live via a real coalesced
/// Initial+Handshake flight where the second packet's `range_start` was
/// non-zero).
type EncryptFn = unsafe extern "system" fn(
    *mut u64,
    *const core::ffi::c_void,
    u64,
    usize,
    usize,
    *mut u8,
    usize,
);

static DECRYPT_HOOK: OnceLock<GenericDetour<DecryptFn>> = OnceLock::new();
static ENCRYPT_HOOK: OnceLock<GenericDetour<EncryptFn>> = OnceLock::new();

fn identity_key(self_ptr: *const core::ffi::c_void) -> usize {
    match crate::hooks::thread_last_socket() {
        Some(s) => {
            // Same fix already applied to `rustls_quic.rs`/`quic_go.rs`/
            // `ngtcp2.rs` this session -- see any of their own doc
            // comments for the real duplicate-`PlainSocket`-capture bug
            // this closes.
            crate::hooks::mark_tls_wrapped_socket(s.0 as usize);
            s.0 as usize
        }
        None => self_ptr as usize,
    }
}

/// Response direction. Pass-through first (same shape as `ngtcp2.rs`'s
/// own decrypt side): the real call already knows how to find and
/// validate the AEAD tag, so there's no way to apply an edit before it
/// runs the way encrypt's hook does. Confirmed live, consistently
/// across ~14 real decrypt calls against `cloudflare-quic.com`:
/// `sret[8]` (the `Ok(usize)` payload on success) always equals exactly
/// `buf_len - hdr_len - 16`, and the decrypted plaintext lands in-place
/// at `buf[hdr_len .. hdr_len + plaintext_len]` (tag stripped from the
/// tail, header bytes before it untouched).
unsafe extern "system" fn hooked_decrypt(
    sret: *mut u64,
    self_ptr: *const core::ffi::c_void,
    pn: u64,
    hdr_len: usize,
    buf_ptr: *mut u8,
    buf_len: usize,
) {
    crate::hooks::wait_for_hook(&DECRYPT_HOOK).call(sret, self_ptr, pn, hdr_len, buf_ptr, buf_len);
    if sret.is_null() || *sret != OK_TAG {
        return;
    }
    let plaintext_len = *sret.add(1) as usize;
    if buf_ptr.is_null() || plaintext_len == 0 || hdr_len.saturating_add(plaintext_len) > buf_len {
        return;
    }
    let data_ptr = buf_ptr.add(hdr_len);
    let original = std::slice::from_raw_parts(data_ptr, plaintext_len).to_vec();
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key(self_ptr));
    let Some(edited) = crate::hooks::capture_and_maybe_edit_quic_impl(
        connection_seq,
        chunk_seq,
        Direction::ServerToClient,
        Source::Quic,
        original,
        order_guard,
        Some(shared::QuicImpl::Neqo),
    ) else {
        return;
    };
    // Shrinking always safe (the engine's shared QUIC frame re-encoder
    // rebuilds the whole packet payload contiguously). Growth has real
    // headroom up to the stripped 16-byte AEAD tag's own trailing
    // space -- no longer needed once this call's own integrity check
    // has already passed -- beyond that there's no more guaranteed-safe
    // room, since anything past `buf_len` could belong to a coalesced
    // subsequent packet in the same datagram. Same reasoning
    // `rustls_quic.rs`/`ngtcp2.rs`'s own decrypt sides already use.
    let capacity = plaintext_len + TAG_LEN;
    if edited.len() > capacity {
        crate::hooks::report_diagnostic(format!(
            "neqo decrypt: edit ({} bytes) exceeds available capacity ({capacity} bytes, original {plaintext_len} + {TAG_LEN}-byte tag slack) -- declining rather than truncating",
            edited.len()
        ));
        return;
    }
    let written = edited.len();
    std::ptr::copy_nonoverlapping(edited.as_ptr(), data_ptr, written);
    if written != plaintext_len {
        *sret.add(1) = written as u64;
        crate::hooks::report_edit_outcome_quic_impl(
            connection_seq,
            chunk_seq,
            Direction::ServerToClient,
            Source::Quic,
            edited,
            Some(shared::QuicImpl::Neqo),
        );
    }
}

/// Request direction. Edit-before-call (the real call encrypts whatever
/// is already sitting in the plaintext region of `buf`, same as every
/// other QUIC/TLS in-place encrypt hook in this project). Confirmed
/// live, via a fresh Frida probe specifically for this (the output
/// semantics were NOT assumed from `decrypt`'s): on success `sret[8]`
/// always equals exactly `buf_len - range_end` -- i.e. it simply
/// reports back the size of the region `encrypt` operated on, which
/// never actually changes, because the caller pre-sizes `buf` to its
/// FINAL ciphertext length up front (`buf[range_end .. buf_len - 16]`
/// holds the plaintext going in, with the trailing 16 bytes reserved
/// for the AEAD tag the real call fills in; after the call,
/// `buf[range_end .. buf_len]` holds ciphertext+tag occupying that same
/// total span). There is therefore no growth headroom at all here --
/// the buffer is exactly as large as the caller already committed to,
/// tag included -- matching `rustls_quic.rs`'s own encrypt side, which
/// has the identical limitation for the identical reason.
unsafe extern "system" fn hooked_encrypt(
    sret: *mut u64,
    self_ptr: *const core::ffi::c_void,
    pn: u64,
    range_start: usize,
    range_end: usize,
    buf_ptr: *mut u8,
    buf_len: usize,
) {
    if buf_ptr.is_null() || range_end.saturating_add(TAG_LEN) > buf_len {
        crate::hooks::wait_for_hook(&ENCRYPT_HOOK).call(sret, self_ptr, pn, range_start, range_end, buf_ptr, buf_len);
        return;
    }
    let plaintext_ptr = buf_ptr.add(range_end);
    let plaintext_len = buf_len - range_end - TAG_LEN;
    if plaintext_len == 0 {
        crate::hooks::wait_for_hook(&ENCRYPT_HOOK).call(sret, self_ptr, pn, range_start, range_end, buf_ptr, buf_len);
        return;
    }
    let original = std::slice::from_raw_parts(plaintext_ptr, plaintext_len).to_vec();
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key(self_ptr));
    let Some(edited) = crate::hooks::capture_and_maybe_edit_quic_impl(
        connection_seq,
        chunk_seq,
        Direction::ClientToServer,
        Source::Quic,
        original,
        order_guard,
        Some(shared::QuicImpl::Neqo),
    ) else {
        crate::hooks::wait_for_hook(&ENCRYPT_HOOK).call(sret, self_ptr, pn, range_start, range_end, buf_ptr, buf_len);
        return;
    };
    if edited.len() > plaintext_len {
        crate::hooks::report_diagnostic(format!(
            "neqo encrypt: edit ({} bytes) exceeds original plaintext capacity ({plaintext_len} bytes) -- declining rather than growing",
            edited.len()
        ));
        crate::hooks::wait_for_hook(&ENCRYPT_HOOK).call(sret, self_ptr, pn, range_start, range_end, buf_ptr, buf_len);
        return;
    }
    let shrunk = edited.len() != plaintext_len;
    std::ptr::copy_nonoverlapping(edited.as_ptr(), plaintext_ptr, edited.len());
    if shrunk {
        // Real, valid QUIC PADDING framing (RFC 9000 S19.1), not a hack
        // -- the caller already committed `buf_len`/`range_end` (the
        // outer packet's own length) before this hook ever ran, and
        // there's no out-parameter here to report a change through
        // (unlike decrypt's `sret[8]`).
        std::ptr::write_bytes(plaintext_ptr.add(edited.len()), 0, plaintext_len - edited.len());
    }
    crate::hooks::wait_for_hook(&ENCRYPT_HOOK).call(sret, self_ptr, pn, range_start, range_end, buf_ptr, buf_len);
    if shrunk {
        crate::hooks::report_edit_outcome_quic_impl(
            connection_seq,
            chunk_seq,
            Direction::ClientToServer,
            Source::Quic,
            edited,
            Some(shared::QuicImpl::Neqo),
        );
    }
}

fn install_one<F>(label: &str, signature: &str, detour_fn: F, slot: &'static OnceLock<GenericDetour<F>>)
where
    F: retour::Function + Copy,
{
    let Some(base) = crate::staticssl::find_module_by_prefix("xul.dll") else {
        crate::hooks::report_diagnostic(format!("neqo static scan: xul.dll not loaded in this process, skipping {label}"));
        return;
    };
    let Some((read_fn, lookup_fn, base, executable_sections)) =
        crate::staticssl::resolve_executable_sections_at(base, "neqo static scan")
    else {
        return;
    };
    let Some(addr) = crate::staticssl::find_validated(read_fn, lookup_fn, base, &executable_sections, &Pattern::parse(signature)) else {
        crate::hooks::report_diagnostic(format!("neqo static scan: {label} signature did not match this xul.dll build"));
        return;
    };
    crate::hooks::report_diagnostic(format!("neqo static scan: matched {label}, addr=0x{addr:x}"));
    let target: F = unsafe { std::mem::transmute_copy(&addr) };
    match unsafe { GenericDetour::<F>::new(target, detour_fn) } {
        Ok(hook) => match unsafe { hook.enable() } {
            Ok(()) => {
                let _ = slot.set(hook);
                crate::hooks::report_diagnostic(format!("hook installed and enabled: neqo {label}"));
            }
            Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for neqo {label}: {e}")),
        },
        Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for neqo {label}: {e}")),
    }
}

pub fn install() {
    install_one("CryptoDxState::decrypt", DECRYPT_SIGNATURE, hooked_decrypt as DecryptFn, &DECRYPT_HOOK);
    install_one("CryptoDxState::encrypt", ENCRYPT_SIGNATURE, hooked_encrypt as EncryptFn, &ENCRYPT_HOOK);
}

pub fn uninstall() {
    if let Some(hook) = DECRYPT_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = ENCRYPT_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
}
