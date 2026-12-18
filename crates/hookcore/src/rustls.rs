//! Locates and hooks `rustls::record_layer::RecordLayer::decrypt_incoming`
//! inside a process that statically links rustls, by byte-signature
//! scanning its main executable — same shape of problem `staticssl.rs`
//! solves for a statically-linked OpenSSL, and reuses its PE-walking/
//! `RtlLookupFunctionEntry`-validation machinery directly (see that
//! module's own doc comment for why the validation step matters: a
//! byte match alone isn't trusted, only one confirmed to be a real
//! function's entry point by the same API the OS itself uses for stack
//! unwinding).
//!
//! **Response direction**: `decrypt_incoming` is a single, non-generic
//! function that every cipher suite's decryption dispatches through (via
//! a `Box<dyn MessageDecrypter>` vtable call inside it) — confirmed live
//! (Frida, both a minimal probe and the real `echo-client` test fixture,
//! in both symbol-bearing and fully `strip = true` release builds) to
//! survive as a real, standalone, uniquely-byte-matchable function.
//!
//! **Request direction**: `RecordLayer::encrypt_outgoing`, the would-be
//! cipher-agnostic equivalent, is NOT usable — confirmed dead code in
//! every release build checked so far (zero `call` sites anywhere in the
//! binary — LLVM always inlines its tiny single-vtable-call body into
//! its one caller). The next candidate down, the concrete
//! `aws_lc_rs::tls13::GcmMessageEncrypter::encrypt` Rust impl, is
//! *also* dead code specifically for an app calling through
//! `tokio-rustls`'s async wrapper (confirmed live: fires in a minimal
//! synchronous probe, zero `call` sites in `echo-client.exe`) — the
//! same function can be real in one calling context and fully inlined
//! away in another. Went one level further down, into real
//! (non-Rust-inlinable) C code: `aws-lc-rs`'s own
//! `UnboundKey::seal_in_place_append_tag::<PrefixedPayload>` — see
//! `SEAL_APPEND_TAG_SIGNATURE`'s own doc comment for the full
//! derivation, including a first attempt one level lower
//! (`aead_aes_gcm_tls13_seal_scatter`) that installed and fired
//! correctly but still produced real, live `BadRecordMac` failures on
//! any length-changing edit — the bug and why this anchor fixes it are
//! both covered there. Only `aws_lc_rs`'s TLS 1.3 GCM path so far (the
//! single most common real case: `aws_lc_rs` is rustls 0.23's default
//! provider, TLS 1.3 the overwhelmingly common negotiated version).
//! Other negotiated suites (ChaCha20Poly1305, TLS 1.2, the `ring`
//! backend) aren't covered — each needs its own signature and its own
//! caller-logic confirmation, same scope of work this one took, not yet
//! done.
//!
//! Tied to exactly rustls 0.23.46 on Windows x64 — same fragility-by-
//! nature caveat as every signature in `staticssl.rs`: a different
//! rustls version, a different compiler, or different optimization
//! settings can silently stop this matching. Cross-app transferability
//! (a real third-party app, not a recompile of this project's own test
//! fixtures) is untested.
//!
//! ## Calling convention (confirmed live, not from any documented ABI —
//! `decrypt_incoming` is `pub(crate)` inside rustls, an internal
//! function with no stability guarantee at all)
//!
//! `fn decrypt_incoming<'a>(&mut self, encr: InboundOpaqueMessage<'a>) ->
//! Result<Option<Decrypted<'a>>, Error>` compiles, on Windows x64, to a
//! 4-argument `extern "system"`-shaped function: `Result<Option<Decrypted>,
//! Error>` doesn't fit in two registers, so the Microsoft x64 ABI's
//! hidden-sret-pointer rule applies (same rule a normal C function
//! returning an oversized struct would follow) and every other argument
//! shifts right by one register:
//! - `RCX` = hidden sret pointer, written by the real call.
//! - `RDX` = `&mut self` (the `RecordLayer`), stable across every call on
//!   one connection.
//! - `R8` = pointer to `{data_ptr: *mut u8, len: u64}` (part of `encr`'s
//!   payload — `InboundOpaqueMessage::payload: BorrowedPayload<'a>`,
//!   itself a fat pointer).
//! - `R9` = the record's `ContentType` as a plain scalar, not a pointer.
//!
//! The sret buffer's layout, confirmed by reading the *caller's own*
//! branch logic on the result (ground truth for what the compiler
//! actually treats as meaningful, not guesswork from a hex dump) at one
//! of `echo-client.exe`'s real call sites:
//! - byte at offset 0: `0xFF` iff `Ok(...)` — anything else is `Err(...)`
//!   (confirmed by deliberately corrupting a ciphertext byte to force a
//!   real MAC failure and observing a non-`0xFF` value land here).
//! - `u16` at offset `0x1a`: `0xFFFF` iff the `Option<Decrypted>` is
//!   `None` (this call was a pass-through — `decrypt_state` wasn't
//!   `Active` yet, nothing new to capture) — the caller's own code
//!   literally does `cmp word [sret+0x1a], 0xffff`. Almost certainly
//!   riding on `ProtocolVersion`'s own niche (it's a bare `u16` wrapper),
//!   not a dedicated discriminant byte — not fully decoded, not needed
//!   to be: the check alone is enough to gate on safely.
//! - offset `0x08`: `data_ptr` — confirmed (independently, across every
//!   Frida run this project has done against this function) to equal
//!   the *same* pointer the ciphertext came in on at `R8+0x00` —
//!   decryption happens in place, never into a new allocation.
//! - offset `0x10`: `len` — the real plaintext length (shorter than the
//!   ciphertext length that came in, by the AEAD tag + any TLS 1.3
//!   padding).
//!
//! Only these four facts are relied on below. Everything else in the
//! sret buffer (the real `ContentType`, `want_close_before_decrypt`,
//! exact `Error` shape) is deliberately left alone — this hook only
//! ever touches bytes at `data_ptr`.
//!
//! ## Growing edits — real slack, confirmed live
//!
//! The incoming ciphertext's own length (read from `R8`'s `len` field
//! *before* the real call) is consistently larger than the plaintext
//! length the same call produces in `sret` — confirmed live (Frida,
//! five separate real records on a TLS 1.3/AES-GCM connection) to be
//! exactly 17 bytes larger every time: the AEAD tag (16 bytes for
//! GCM/ChaCha20Poly1305) plus the trailing real `ContentType` byte TLS
//! 1.3 strips off during unpadding. Both ends, confirmed via the same
//! trace, point at the *same* buffer. That gap is real, physically
//! writable slack in the identical memory the ciphertext occupied,
//! already consumed/verified and never read again — the hook below
//! grows into it up to the original ciphertext's own length (no sibling
//! buffer descriptor to update here — only the one `len` field).
//!
//! First attempt at supporting growth here did something different and
//! wrong: when an edit exceeded the original `len`, it truncated the
//! *edited* buffer to `len` and wrote that. That keeps the edited
//! buffer's own prefix, not the original content — if the edit inserted
//! text before the very end (not purely appended), the truncated result
//! is corrupted, missing whatever was really at the tail. Confirmed
//! live: this cut off a line's trailing `\n`, hanging the reader
//! waiting for a terminator that would never arrive. Fixed by growing
//! into the real slack instead of ever truncating the edited buffer's
//! own bytes.

use crate::hooks::capture_and_maybe_edit;
use crate::signature::Pattern;
use retour::GenericDetour;
use shared::{Direction, Source};
use std::sync::OnceLock;

/// `unsafe extern "system" fn(sret, self, payload, typ)`, per this
/// module's own doc comment — a 4-argument shape matching the Microsoft
/// x64 ABI's hidden-sret-pointer convention, which the real function's
/// compiled code follows exactly (confirmed live) even though nothing
/// about Rust's own internal calling convention guarantees that.
type DecryptIncomingFn = unsafe extern "system" fn(*mut u8, *mut core::ffi::c_void, *mut core::ffi::c_void, u64);
/// `UnboundKey::seal_in_place_append_tag::<Aad<[u8;5]>, PrefixedPayload>`
/// — `aws-lc-rs`'s own Rust-level API, one level *above*
/// `aead_aes_gcm_tls13_seal_scatter` (this module's first, superseded
/// anchor for this direction — see `SEAL_APPEND_TAG_SIGNATURE`'s own
/// doc comment for why). Confirmed via `nm`/objdump on this project's
/// own `echo-client.exe` to be a real, separately-compiled,
/// demangled-identifiable function.
///
/// Only the two arguments this hook actually touches are given real
/// types; the rest are opaque placeholders of the right size/register
/// so the real calling convention lines up for the forwarded call —
/// confirmed, by reading the caller's own branch logic, that none of
/// them matter to the fix below:
/// - `RCX` = hidden sret pointer (`Result<(), Unspecified>`, a 1-byte
///   discriminant: `0x00`=`Ok`, `0x01`=`Err`).
/// - `RDX`, `R8`, `R9` = opaque (confirmed live: a key/algorithm
///   context, a bound used only for an unrelated overflow check, and a
///   nonce-related dispatch flag — none touched here).
/// - stack arg5 (entry-relative `[rsp+0x28]`) = `ad`: pointer to the
///   5-byte TLS record header used as this record's AEAD associated
///   data — confirmed by tracing it straight into the lower call's own
///   `ad`/`ad_len` stack slots.
/// - stack arg6 (entry-relative `[rsp+0x30]`) = `in_out`: pointer to
///   `PrefixedPayload`'s own 3-field repr (`{cap: u64, data_ptr: *mut
///   u8, len: u64}` at offsets `0/8/0x10` — confirmed live, Frida, real
///   readable plaintext at `data_ptr+5`). `PrefixedPayload`'s first 5
///   bytes are a *prefix* reserved for the same record header (hence
///   the name) — real plaintext (body + trailing real `ContentType`
///   byte) starts at `data_ptr+5`, length `len-5`.
type SealAppendTagFn = unsafe extern "system" fn(
    *mut u8, // RCX: sret (Result<(), Unspecified>)
    u64,     // RDX: opaque, forwarded untouched
    u64,     // R8: opaque, forwarded untouched
    u64,     // R9: opaque, forwarded untouched
    *mut u8, // stack+0x28: ad (5-byte TLS record header)
    *mut u8, // stack+0x30: in_out (PrefixedPayload*)
) -> ();

static DECRYPT_HOOK: OnceLock<GenericDetour<DecryptIncomingFn>> = OnceLock::new();
static SEAL_APPEND_TAG_HOOK: OnceLock<GenericDetour<SealAppendTagFn>> = OnceLock::new();

#[derive(serde::Deserialize)]
struct KnownSignature {
    label: String,
    decrypt_incoming: String,
}

/// One confirmed-real entry: rustls 0.23.46 on Windows x64, release
/// profile (both a minimal standalone probe and a real multi-dependency
/// app — `echo-client`/`echo-server` — checked; both symbol-bearing and
/// fully `strip = true` builds checked). The prologue plus the
/// `decrypt_state == Active` field check (`cmp BYTE PTR [rdx+0x4a],0x2`)
/// together were enough to match uniquely (exactly one hit) across every
/// build tried so far.
static KNOWN_SIGNATURES: std::sync::LazyLock<Vec<KnownSignature>> = std::sync::LazyLock::new(|| {
    crate::signatures::load("rustls", include_str!("../../../signatures/rustls.json"))
});

/// Request/encrypt-side coverage, rustls 0.23.46 on Windows x64, default
/// crypto provider (`aws_lc_rs`), TLS 1.3 + AES-GCM only so far.
///
/// `RecordLayer::encrypt_outgoing` is dead code in release builds (see
/// this module's top doc comment). The next candidate up,
/// `aws_lc_rs::tls13::GcmMessageEncrypter::encrypt` (the Rust-level
/// cipher impl), looked like the fix — confirmed live via Frida to fire
/// on every real write from a minimal, synchronous probe — but confirmed
/// live to be **dead code too** in `echo-client.exe` specifically (zero
/// `call` sites anywhere in the binary, via the same objdump
/// cross-reference check that found `encrypt_outgoing` dead). The
/// difference: `echo-client` calls through `tokio-rustls`'s async
/// wrapper, and that calling context causes LLVM to inline even the
/// concrete cipher impl away into its own internal buffering — the same
/// function can be real in one calling context and fully inlined in
/// another, which is the real lesson here, not anything specific to
/// this one function.
///
/// **First attempt (superseded): `aead_aes_gcm_tls13_seal_scatter`.**
/// Going one level further down from the dead Rust code worked, in the
/// sense of finding a real, firing, non-inlined function: `aws-lc-rs`
/// wraps AWS-LC (a BoringSSL fork, real C code), and its actual
/// per-record AEAD sealing happens in a genuine C function,
/// `aead_aes_gcm_tls13_seal_scatter` — confirmed via objdump to be a
/// real, distinct, cross-referenced function, and confirmed live via
/// Frida to actually fire for `echo-client.exe`'s real writes, with
/// real TLS framing visible in its own arguments (`ad` = the exact
/// 5-byte TLS record header, `nonce_len`=12, `max_out_tag_len`=16).
/// Editing `in_len` there correctly shrinks the real ciphertext — but
/// confirmed live, on a genuine shortening edit (not just same-length),
/// to still produce a real `BadRecordMac`. Root cause, confirmed via
/// objdump on this anchor's *caller*,
/// `UnboundKey::seal_in_place_append_tag`: that caller reads
/// `in_out.len` into a register exactly once, at its own entry, and
/// uses that cached (now-stale) value for two things *after* the lower
/// call returns — where to write the 16-byte GCM tag (`data_ptr +
/// cached_len`), and what to set `in_out.len` to afterward
/// (`cached_len + 16`). Shrinking at the lower hook alone produces a
/// buffer whose *content* is a short, correct ciphertext followed by
/// stale garbage instead of its tag, but whose *declared length* still
/// claims the original, longer size — exactly what a receiver's
/// independent MAC check rejects. Separately patching that lower hook's
/// own `ad` argument (to keep the tag's own AAD input consistent with
/// the shorter length) was necessary but not sufficient, since it fixes
/// what the tag is computed over, not where it's written or what length
/// gets declared.
///
/// **Current anchor: `UnboundKey::seal_in_place_append_tag`.** Hooking
/// one level higher, at the caller that owns the stale cached length,
/// fixes this directly — mutate `in_out.len` (and the plaintext at
/// `data_ptr+5`) *before* forwarding to the real function, so its own
/// entry read picks up the edit; the lower AEAD call's `in_len`, the
/// tag's write offset, and the final `in_out.len` bump then all follow
/// the edit automatically, with no further patching needed at the lower
/// level. See `SealAppendTagFn`'s own doc comment for the confirmed
/// argument layout and `hooked_seal_append_tag`'s for the full fix.
/// NOTE: the two public BoringSSL-style entry points one might expect
/// to find any of this through instead, `EVP_AEAD_CTX_seal`/
/// `_seal_scatter`, were tried first (during the lower-anchor
/// investigation) and confirmed live to NOT be the real path (each
/// fires exactly once, for a fixed-size buffer unrelated to any real
/// TLS content — almost certainly AWS-LC's own power-on self-test) —
/// `aws-lc-rs`'s public API bypasses the generic EVP_AEAD dispatch layer
/// entirely, same as `ring` (which it's designed to be API-compatible
/// with) always did.
///
/// **Formerly a known limitation, now fixed**: neither this anchor nor the
/// superseded lower one carries any stable per-connection identity
/// (confirmed live: the concrete cipher context rotates between the
/// client's own Finished message and its first real request) — unlike
/// `decrypt_incoming`, which hands us the stable `RecordLayer` pointer
/// directly. Resolved via `hooks::thread_last_socket()`, keyed as this
/// hook's own connection identity directly. This used to mean a connection's
/// request and response traffic showed up as two separate entries in the
/// UI instead of one bidirectional connection — fixed by making
/// `hooked_decrypt_incoming` (and the MSVC cross-app decrypt dispatcher)
/// key off the same `thread_last_socket()` identity instead of their own
/// `self_ptr`, unifying both directions under one entry.
///
/// Other negotiated suites (ChaCha20Poly1305, TLS 1.2, the `ring`
/// backend) aren't covered — each needs its own signature, same scope of
/// work this one took.
///
/// Confirmed unique via `nm`/objdump on this project's own
/// `echo-client.exe` — the specific stack-frame constants (`0xd8`
/// locals, reading its 6th argument from `[rsp+0x148]` post-prologue)
/// make this prologue distinctive well before any wildcarded byte would
/// be needed.
const SEAL_APPEND_TAG_SIGNATURE: &str = "41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC D8 00 00 00 \
     0F 29 BC 24 C0 00 00 00 0F 29 B4 24 B0 00 00 00 4D 89 CC \
     48 8B 9C 24 48 01 00 00 48 8B 7B 10 48 83 FF 04";

unsafe fn hooked_decrypt_incoming(
    hook: &'static OnceLock<GenericDetour<DecryptIncomingFn>>,
    sret: *mut u8,
    self_ptr: *mut core::ffi::c_void,
    payload_ptr: *mut core::ffi::c_void,
    typ: u64,
) {
    // The incoming ciphertext's own length, read *before* the real call
    // -- decryption happens in place, and confirmed live (Frida, a real
    // TLS 1.3/AES-GCM connection): this is consistently 17 bytes larger
    // than the plaintext length the same call produces (the AEAD tag +
    // the trailing real `ContentType` byte TLS 1.3 strips during
    // unpadding), real slack in the very same buffer. `None` if
    // `payload_ptr` is null (shouldn't happen for a real call).
    let in_len = (!payload_ptr.is_null()).then(|| *(payload_ptr.add(8) as *const u64) as usize);

    crate::hooks::wait_for_hook(hook).call(sret, self_ptr, payload_ptr, typ);
    // `Err(...)` -- nothing was decrypted, nothing to capture.
    if *sret != 0xFF {
        return;
    }
    // `Option<Decrypted>` is `None` -- a pass-through call (not yet
    // decrypting), no new plaintext exists here.
    let none_niche = *(sret.add(0x1a) as *const u16);
    if none_niche == 0xFFFF {
        return;
    }
    // The real (post-unpadding) `ContentType`, confirmed live at offset
    // 0x19 across every record type seen on a real connection (0x16
    // Handshake, 0x17 ApplicationData, 0x15 Alert -- exactly RFC 8446's
    // own values). Unlike an application-level hook (`SSL_read` and
    // friends), this record-layer hook sees *every* successfully
    // decrypted record, including ones the application itself never
    // sees because the TLS library consumes them internally -- TLS 1.3's
    // automatic post-handshake `NewSessionTicket` (Handshake-type,
    // binary ticket bytes) is a real, confirmed-live example: it arrives
    // immediately after the handshake, before any genuine application
    // data, and capturing it was poisoning the engine's HTTP/2-vs-
    // plaintext classifier (binary-looking bytes seen first permanently
    // misclassified the whole connection). Only `ApplicationData` is
    // actual user-visible traffic; everything else is TLS's own
    // housekeeping and is skipped here, never even reaching
    // `capture_and_maybe_edit`.
    const CONTENT_TYPE_APPLICATION_DATA: u8 = 0x17;
    if *sret.add(0x19) != CONTENT_TYPE_APPLICATION_DATA {
        return;
    }
    let data_ptr = *(sret.add(0x08) as *const *mut u8);
    let len = *(sret.add(0x10) as *const u64) as usize;
    if data_ptr.is_null() || len == 0 {
        return;
    }
    let original = std::slice::from_raw_parts(data_ptr, len).to_vec();
    // Connection-entry UX gap fix: key by the real Winsock socket handle
    // (same identity the encrypt/request-side hooks already use, e.g.
    // `hooked_seal_append_tag`'s own doc comment) instead of the rustls
    // `self_ptr`, so a connection's request and response traffic land
    // under the SAME Connections-panel entry instead of two separate
    // ones. Falls back to `self_ptr` (the old behavior) on the rare call
    // where no socket I/O happened yet on this thread.
    let identity_key = crate::hooks::thread_last_socket().map(|s| s.0 as usize).unwrap_or(self_ptr as usize);
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key);
    if let Some(edited) =
        capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::Rustls, original, order_guard)
    {
        // Capacity = the original ciphertext's own length -- the
        // farthest this can safely grow within the same buffer. Falls
        // back to `len` (no growth) if `in_len` wasn't available.
        // Shrinking/same-length never needed this (`len` itself is
        // always a safe floor).
        let capacity = in_len.unwrap_or(len).max(len);
        let written = edited.len().min(capacity);
        std::ptr::copy_nonoverlapping(edited.as_ptr(), data_ptr, written);
        if written != len {
            *(sret.add(0x10) as *mut u64) = written as u64;
        }
        // A growing edit might not fully fit (past `capacity`) -- only
        // known here, after actually trying. The engine withholds
        // display/decode of any growing `Rustls` edit until it hears
        // this (see `shared::HookToEngine::EditOutcome`'s doc comment;
        // same treatment `electron_aead.rs` gives a growing `BoringSsl`
        // edit, for the same reason — a shrink-or-equal edit always
        // applies in full with no ambiguity to report).
        if edited.len() > len {
            crate::hooks::report_edit_outcome(
                connection_seq,
                chunk_seq,
                Direction::ServerToClient,
                Source::Rustls,
                edited[..written].to_vec(),
            );
        }
    }
}

unsafe extern "system" fn hooked_decrypt_incoming_gnu(
    sret: *mut u8,
    self_ptr: *mut core::ffi::c_void,
    payload_ptr: *mut core::ffi::c_void,
    typ: u64,
) {
    hooked_decrypt_incoming(&DECRYPT_HOOK, sret, self_ptr, payload_ptr, typ)
}

/// Request/encrypt direction. Editing has to happen *before* the real
/// call, not after — unlike decrypt, the real ciphertext is a direct
/// function of the (possibly-edited) plaintext. The real plaintext
/// (confirmed live to include a trailing real `ContentType` byte —
/// `decrypt_incoming`'s own doc comment covers the symmetric case on
/// the read side) lives at `data_ptr+5` through `in_out.len`, where
/// `data_ptr`/`len` are `PrefixedPayload`'s own fields — stripped
/// before `capture_and_maybe_edit` sees it, and re-appended before
/// writing back, so what the user edits is just the real application
/// bytes, never TLS's own framing.
///
/// Mutating `in_out.len` here, *before* calling the real function, is
/// the actual fix (see `SEAL_APPEND_TAG_SIGNATURE`'s doc comment for
/// the full derivation and why a lower hook point couldn't do this
/// correctly): the real function reads `in_out.len` into a register
/// once, at its own entry, and that single read is what everything
/// downstream — the lower AEAD call's `in_len`, the tag's write offset,
/// the final `in_out.len` bump — ends up following. Edit the length
/// before the real call even starts, and all of that happens correctly
/// for free.
///
/// Conservative on growth: the real function's own capacity-check-and-
/// grow logic only runs *after* the lower encrypt call, to make room for
/// the 16-byte tag — by the time that runs, the plaintext has already
/// been read from `data_ptr+5` at whatever length was declared here, so
/// growing the plaintext itself first would require growing the
/// allocation ourselves, before this function is even entered. Not
/// attempted yet — only same-length-or-shrinking edits are applied; a
/// growing edit is left alone entirely (not truncated — see
/// `hooked_decrypt_incoming`'s own doc comment for why truncating an
/// edited buffer's own prefix is actively worse than declining it).
unsafe extern "system" fn hooked_seal_append_tag(
    sret: *mut u8,
    arg_rdx: u64,
    arg_r8: u64,
    arg_r9: u64,
    ad: *mut u8,
    in_out: *mut u8,
) {
    let call = || crate::hooks::wait_for_hook(&SEAL_APPEND_TAG_HOOK).call(sret, arg_rdx, arg_r8, arg_r9, ad, in_out);
    if in_out.is_null() {
        return call();
    }
    let total_len = *(in_out.add(0x10) as *const u64) as usize;
    // `PrefixedPayload`'s first 5 bytes are the record-header prefix,
    // never real content -- bail if there isn't at least that much.
    if total_len <= 5 {
        return call();
    }
    let data_ptr = *(in_out.add(0x08) as *const *mut u8);
    if data_ptr.is_null() {
        return call();
    }
    let body_len = total_len - 5;
    let body = std::slice::from_raw_parts(data_ptr.add(5), body_len);
    // Same `ApplicationData`-only filter `hooked_decrypt_incoming`
    // applies on the read side, for the same reason (confirmed live
    // there: capturing a `NewSessionTicket` poisoned the engine's
    // classifier).
    const CONTENT_TYPE_APPLICATION_DATA: u8 = 0x17;
    if body[body_len - 1] != CONTENT_TYPE_APPLICATION_DATA {
        return call();
    }
    let original = body[..body_len - 1].to_vec();
    let Some(socket) = crate::hooks::thread_last_socket() else {
        return call();
    };
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(socket.0 as usize);
    let Some(edited) =
        capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::Rustls, original.clone(), order_guard)
    else {
        return call();
    };
    let plaintext_body_len = body_len - 1; // excludes the trailing ContentType byte
    if edited.len() > plaintext_body_len {
        // Growing isn't safe here yet -- see this function's own doc
        // comment for why. Report the real (unedited) outcome so the
        // engine's `awaits_confirmation` reservation for this chunk
        // (`ui.rs`, shared with the request-direction growth case the
        // *other* Rustls encrypt anchor -- `hooked_tls12_encrypt` --
        // genuinely supports) resolves instead of hanging forever
        // waiting for an `EditOutcome` that would otherwise never come.
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ClientToServer, Source::Rustls, original);
        return call();
    }
    std::ptr::copy_nonoverlapping(edited.as_ptr(), data_ptr.add(5), edited.len());
    *data_ptr.add(5 + edited.len()) = CONTENT_TYPE_APPLICATION_DATA;
    let new_total_len = (5 + edited.len() + 1) as u64;
    if new_total_len != total_len as u64 {
        *(in_out.add(0x10) as *mut u64) = new_total_len;
        // The wire-visible record header's own length field (last 2 of
        // its 5 bytes, big-endian) -- both the prefix bytes in this
        // same buffer *and* the separate `ad` buffer passed to this
        // call need it, confirmed by objdump to be two independent
        // copies of what's logically the same value.
        let new_cipher_len = (new_total_len - 5 + 16) as u16; // plaintext+typebyte + GCM tag
        let len_bytes = new_cipher_len.to_be_bytes();
        *data_ptr.add(3) = len_bytes[0];
        *data_ptr.add(4) = len_bytes[1];
        if !ad.is_null() {
            *ad.add(3) = len_bytes[0];
            *ad.add(4) = len_bytes[1];
        }
    }
    call()
}

/// `GcmMessageEncrypter::encrypt`/`ChaCha20Poly1305MessageEncrypter::encrypt`
/// (`rustls::crypto::aws_lc_rs::tls12`) — TLS 1.2's two
/// `MessageEncrypter` impls, the concrete trait-level functions this
/// module's top doc comment already established are dead code for
/// TLS 1.3's own impls under `tokio-rustls`'s async wrapper. TLS 1.2's
/// versions turned out to be real, confirmed via `nm` on this project's
/// own `echo-client.exe`: both have genuine, separately-compiled, non-
/// inlined symbols, unlike TLS 1.3's. This is a *better* anchor than
/// `SealAppendTagFn` where it's available — the highest possible level
/// (the actual `fn encrypt(&mut self, msg: OutboundPlainMessage, seq) ->
/// Result<OutboundOpaqueMessage, Error>` trait method itself), not a
/// lower-level primitive it eventually calls into.
///
/// Confirmed via objdump (both functions, byte-identical offsets,
/// implementing the same trait method) *and* corrected via live Frida-
/// style diagnostic dumps against this project's own `echo-client.exe`
/// (the objdump-only reading of this struct was wrong on the first
/// attempt -- see below) that `R8` points to the *whole*
/// `OutboundPlainMessage`, not just its `payload` field:
/// - offset `0x00`: `OutboundChunks`'s own discriminant -- `0` is the
///   `Single(&[u8])` variant (confirmed via a `cmp qword [r8],0; cmove`
///   pattern in both functions); any other value isn't understood here
///   and is left alone entirely, same conservative stance as every other
///   hook in this module when the shape doesn't match what's confirmed.
/// - offset `0x08`: pointer to the plaintext bytes -- confirmed live by
///   dumping the bytes at this address and seeing the real message text.
/// - offset `0x10`: the plaintext length, as a plain `u64`, read
///   directly -- confirmed live against a message of a distinctive,
///   known length (26 bytes + framing = 30), matching exactly. **This
///   corrects a first, objdump-only reading of this struct**: the real
///   disassembly does `mov rax,[r8+0x10]; mov rdx,[r8+0x18]; sub
///   rdx,rax; cmp qword [r8],0; cmove rax,rdx` -- which looks like
///   "subtract two pointers at 0x10/0x18 to get a length," and that's
///   what a first pass concluded. Live data proved otherwise: offset
///   `0x18` holds an unrelated, leftover-looking value with no
///   relationship to the real pointer at `0x08`, while `0x10` alone
///   already holds the exact correct length. The `cmove` is almost
///   certainly selecting between two *different* `OutboundChunks`
///   variants' overlapping field layouts (`Single`'s own direct length
///   at `0x10` vs. some other variant's `end - start` computed from
///   `0x10`/`0x18`) -- for discriminant `0` specifically, the direct
///   read is what's real, and `0x18` is simply unused, unrelated memory
///   for that variant. Lesson: a static disassembly reading that merely
///   *looks* internally consistent (the subtraction compiles and the
///   cmove is real) is still a guess about *semantics* until confirmed
///   against live data -- this project's own established methodology,
///   re-learned the hard way here instead of applied up front.
/// - offset `0x20`: `typ: ContentType` as a plain byte -- confirmed via
///   a jump table dispatching on exactly `0x14`-`0x18` (ChangeCipherSpec
///   through Heartbeat, RFC 8446's own values), found by locating where
///   the function reads `msg.typ` to build its own return value. Unlike
///   the TLS 1.3 anchors, this is the *real* content type read directly
///   off the struct -- no trailing-byte trick needed, since TLS 1.2
///   never masks every record as ApplicationData the way TLS 1.3 does.
///
/// `RCX`=sret (`Result<OutboundOpaqueMessage, Error>`, not decoded here
/// -- this hook never touches it, only forwards it), `RDX`=`&mut self`
/// (the concrete encrypter, not touched here either), `R8`=`&mut
/// OutboundPlainMessage` as described above, `R9`=`seq: u64` (forwarded
/// untouched).
///
/// **Growing is actually safe here**, unlike `SealAppendTagFn`: the real
/// function allocates its own fresh `PrefixedPayload` from scratch,
/// sized from whatever `{ptr, len}` we hand it -- there's no
/// pre-existing allocation to overflow, so an edit of any length just
/// works, no "declare it won't grow" compromise needed. The edited
/// bytes live in a `Vec` owned by this hook's own stack frame, which
/// outlives the synchronous nested `call()` -- sound without needing to
/// leak or use any shared/thread-local scratch space.
type Tls12EncryptFn = unsafe extern "system" fn(
    *mut u8,                   // RCX: sret (Result<OutboundOpaqueMessage, Error>)
    *mut core::ffi::c_void,    // RDX: &mut self, forwarded untouched
    *mut u8,                   // R8: &mut OutboundPlainMessage
    u64,                       // R9: seq, forwarded untouched
) -> ();

static GCM_TLS12_HOOK: OnceLock<GenericDetour<Tls12EncryptFn>> = OnceLock::new();
static CHACHA_TLS12_HOOK: OnceLock<GenericDetour<Tls12EncryptFn>> = OnceLock::new();
/// Same two functions, but compiled from the `ring` crate instead of
/// `aws_lc_rs` -- a genuinely separate crate, not just a different code
/// path through the same one, so these are distinct addresses needing
/// their own signatures. Confirmed via objdump to have the exact same
/// `OutboundPlainMessage` access pattern as the `aws_lc_rs` versions
/// (same `mov rax,[r8+0x10]; mov rN,[r8+0x18]; sub; cmp qword[r8],0;
/// cmove` shape) -- expected, since `OutboundChunks`/`OutboundPlainMessage`
/// are `rustls`-owned types, not backend-specific, so `hooked_tls12_encrypt`
/// applies unchanged; only the signatures (and which static each installs
/// into) differ.
static GCM_TLS12_RING_HOOK: OnceLock<GenericDetour<Tls12EncryptFn>> = OnceLock::new();
static CHACHA_TLS12_RING_HOOK: OnceLock<GenericDetour<Tls12EncryptFn>> = OnceLock::new();

/// Entry prologue of `GcmMessageEncrypter::encrypt`, confirmed via `nm`/
/// objdump on this project's own `echo-client.exe` to be distinct from
/// `ChaCha20Poly1305MessageEncrypterFn`'s own prologue (different stack
/// frame size, different register used to save `R8`) -- both are given
/// here mainly for documentation; the actual distinguishing bytes are
/// the stack-frame constant (`0x168` here vs `0xd8` for ChaCha) and
/// which callee-saved register receives `R8` (`R12` here vs `R15`).
const GCM_TLS12_SIGNATURE: &str = "41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC 68 01 00 00 \
     4C 89 CB 4D 89 C4 48 89 D7 49 8B 40 10 49 8B 50 18 48 29 C2 49 83 38 00";

/// Entry prologue of `ChaCha20Poly1305MessageEncrypter::encrypt` -- see
/// `GCM_TLS12_SIGNATURE`'s own doc comment for how it differs.
const CHACHA_TLS12_SIGNATURE: &str = "41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC D8 00 00 00 \
     4C 89 CB 4D 89 C7 48 89 D7 49 8B 40 10 49 8B 50 18 48 29 C2 49 83 38 00";

/// `ring` crate's own `GcmMessageEncrypter::encrypt` prologue.
const GCM_TLS12_RING_SIGNATURE: &str = "41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC B8 00 00 00 \
     4D 89 CE 4C 89 C3 48 89 D7 49 8B 40 10 4D 8B 78 18 49 29 C7 49 83 38 00";

/// `ring` crate's own `ChaCha20Poly1305MessageEncrypter::encrypt` prologue.
const CHACHA_TLS12_RING_SIGNATURE: &str = "41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC 88 00 00 00 \
     4C 89 CB 4D 89 C6 48 89 D7 49 8B 40 10 4D 8B 78 18 49 29 C7 49 83 38 00";

/// Shared body for both TLS 1.2 encrypters -- see `Tls12EncryptFn`'s own
/// doc comment for the confirmed argument/struct layout both share
/// (same trait method, same compiler-generated shape).
unsafe fn hooked_tls12_encrypt(
    hook: &'static OnceLock<GenericDetour<Tls12EncryptFn>>,
    sret: *mut u8,
    self_ptr: *mut core::ffi::c_void,
    msg: *mut u8,
    seq: u64,
) {
    let call = || crate::hooks::wait_for_hook(hook).call(sret, self_ptr, msg, seq);
    if msg.is_null() {
        return call();
    }
    let discriminant = *(msg as *const u64);
    if discriminant != 0 {
        // Not the `OutboundChunks::Single` shape this hook understands
        // -- leave it alone entirely rather than guess.
        return call();
    }
    let start = *(msg.add(0x08) as *const *const u8);
    let len = *(msg.add(0x10) as *const u64) as usize;
    if start.is_null() {
        return call();
    }
    let typ = *msg.add(0x20);
    // `ContentType`'s own compact, 0-indexed Rust discriminant
    // (ChangeCipherSpec=0, Alert=1, Handshake=2, ApplicationData=3,
    // Heartbeat=4) -- NOT the wire byte value (0x14-0x18). Confirmed
    // live: a first attempt checked for the wire byte directly (same
    // constant `hooked_decrypt_incoming` and the TLS 1.3 anchors use,
    // reasonably assumed to transfer) and silently rejected every real
    // call, since the struct stores this compact form and only the
    // function's own return-value construction (the jump table this
    // module's top doc comment already describes) converts it to the
    // wire byte -- this hook runs *before* that conversion.
    const CONTENT_TYPE_APPLICATION_DATA: u8 = 3;
    if typ != CONTENT_TYPE_APPLICATION_DATA {
        return call();
    }
    let original = std::slice::from_raw_parts(start, len).to_vec();
    let Some(socket) = crate::hooks::thread_last_socket() else {
        return call();
    };
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(socket.0 as usize);
    let Some(edited) =
        capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::Rustls, original, order_guard)
    else {
        return call();
    };
    // Redirect the message's own `{ptr, len}` pair at our edited buffer --
    // `edited` stays alive for the rest of this function body, which
    // includes the nested, synchronous `call()` below, so the real
    // function never reads through a dangling pointer. No length limit:
    // see `Tls12EncryptFn`'s own doc comment for why growing is sound
    // here specifically.
    *(msg.add(0x08) as *mut *const u8) = edited.as_ptr();
    *(msg.add(0x10) as *mut u64) = edited.len() as u64;
    if edited.len() != len {
        // Unlike `SealAppendTagFn`'s own growth case, this always fully
        // applies -- still report it, so the engine's generic
        // `awaits_confirmation` reservation (`ui.rs`, shared across
        // every Rustls request-direction growth path) resolves the same
        // way for both anchors instead of needing its own special case.
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ClientToServer, Source::Rustls, edited.clone());
    }
    call()
}

unsafe extern "system" fn hooked_gcm_tls12_encrypt(sret: *mut u8, self_ptr: *mut core::ffi::c_void, msg: *mut u8, seq: u64) {
    hooked_tls12_encrypt(&GCM_TLS12_HOOK, sret, self_ptr, msg, seq)
}

unsafe extern "system" fn hooked_chacha_tls12_encrypt(sret: *mut u8, self_ptr: *mut core::ffi::c_void, msg: *mut u8, seq: u64) {
    hooked_tls12_encrypt(&CHACHA_TLS12_HOOK, sret, self_ptr, msg, seq)
}

unsafe extern "system" fn hooked_gcm_tls12_ring_encrypt(sret: *mut u8, self_ptr: *mut core::ffi::c_void, msg: *mut u8, seq: u64) {
    hooked_tls12_encrypt(&GCM_TLS12_RING_HOOK, sret, self_ptr, msg, seq)
}

unsafe extern "system" fn hooked_chacha_tls12_ring_encrypt(sret: *mut u8, self_ptr: *mut core::ffi::c_void, msg: *mut u8, seq: u64) {
    hooked_tls12_encrypt(&CHACHA_TLS12_RING_HOOK, sret, self_ptr, msg, seq)
}

unsafe extern "system" fn hooked_ring_tls13_encrypt(sret: *mut u8, self_ptr: *mut core::ffi::c_void, msg: *mut u8, seq: u64) {
    hooked_tls12_encrypt(&RING_TLS13_ENCRYPT_HOOK, sret, self_ptr, msg, seq)
}

unsafe extern "system" fn hooked_aws_lc_rs_tls13_gcm_encrypt(sret: *mut u8, self_ptr: *mut core::ffi::c_void, msg: *mut u8, seq: u64) {
    hooked_tls12_encrypt(&AWS_LC_RS_TLS13_GCM_ENCRYPT_HOOK, sret, self_ptr, msg, seq)
}

unsafe extern "system" fn hooked_aws_lc_rs_tls13_chacha_encrypt(sret: *mut u8, self_ptr: *mut core::ffi::c_void, msg: *mut u8, seq: u64) {
    hooked_tls12_encrypt(&AWS_LC_RS_TLS13_CHACHA_ENCRYPT_HOOK, sret, self_ptr, msg, seq)
}

pub fn install() {
    let Some((read_fn, lookup_fn, base, executable_sections)) =
        crate::staticssl::resolve_main_module_executable_sections("rustls static scan")
    else {
        return;
    };

    for sig in KNOWN_SIGNATURES.iter() {
        let pattern = Pattern::parse(&sig.decrypt_incoming);
        let Some(addr) = crate::staticssl::find_validated(read_fn, lookup_fn, base, &executable_sections, &pattern) else {
            crate::hooks::report_diagnostic(format!(
                "rustls static scan: signature '{}' did not match this process",
                &sig.label
            ));
            continue;
        };
        crate::hooks::report_diagnostic(format!(
            "rustls static scan: matched signature '{}', decrypt_incoming=0x{:x}",
            &sig.label, addr
        ));
        let target: DecryptIncomingFn = unsafe { std::mem::transmute(addr as *const core::ffi::c_void) };
        match unsafe { GenericDetour::<DecryptIncomingFn>::new(target, hooked_decrypt_incoming_gnu) } {
            Ok(hook) => {
                if let Err(e) = unsafe { hook.enable() } {
                    crate::hooks::report_diagnostic(format!("failed to enable hook for rustls decrypt_incoming: {e}"));
                    continue;
                }
                let _ = DECRYPT_HOOK.set(hook);
                crate::hooks::report_diagnostic("hook installed and enabled: rustls decrypt_incoming".to_string());
                break;
            }
            Err(e) => {
                crate::hooks::report_diagnostic(format!("failed to create detour for rustls decrypt_incoming: {e}"));
            }
        }
    }

    // TLS 1.2's own two concrete
    // `MessageEncrypter` impls, tried regardless of whether TLS 1.3's
    // anchor matched (a process could statically link rustls and still
    // only ever negotiate TLS 1.2, or support both).
    let tls12_targets: &[(&str, &str, Tls12EncryptFn, &'static OnceLock<GenericDetour<Tls12EncryptFn>>)] = &[
        ("GcmMessageEncrypter::encrypt [aws_lc_rs]", GCM_TLS12_SIGNATURE, hooked_gcm_tls12_encrypt, &GCM_TLS12_HOOK),
        (
            "ChaCha20Poly1305MessageEncrypter::encrypt [aws_lc_rs]",
            CHACHA_TLS12_SIGNATURE,
            hooked_chacha_tls12_encrypt,
            &CHACHA_TLS12_HOOK,
        ),
        ("GcmMessageEncrypter::encrypt [ring]", GCM_TLS12_RING_SIGNATURE, hooked_gcm_tls12_ring_encrypt, &GCM_TLS12_RING_HOOK),
        (
            "ChaCha20Poly1305MessageEncrypter::encrypt [ring]",
            CHACHA_TLS12_RING_SIGNATURE,
            hooked_chacha_tls12_ring_encrypt,
            &CHACHA_TLS12_RING_HOOK,
        ),
        (
            "Tls13MessageEncrypter::encrypt [ring]",
            RING_TLS13_ENCRYPT_SIGNATURE,
            hooked_ring_tls13_encrypt,
            &RING_TLS13_ENCRYPT_HOOK,
        ),
        (
            "GcmMessageEncrypter::encrypt (tls13) [aws_lc_rs]",
            AWS_LC_RS_TLS13_GCM_ENCRYPT_SIGNATURE,
            hooked_aws_lc_rs_tls13_gcm_encrypt,
            &AWS_LC_RS_TLS13_GCM_ENCRYPT_HOOK,
        ),
        (
            "AeadMessageEncrypter::encrypt (tls13 ChaCha20Poly1305) [aws_lc_rs]",
            AWS_LC_RS_TLS13_CHACHA_ENCRYPT_SIGNATURE,
            hooked_aws_lc_rs_tls13_chacha_encrypt,
            &AWS_LC_RS_TLS13_CHACHA_ENCRYPT_HOOK,
        ),
    ];
    for (label, signature, hook_fn, slot) in tls12_targets {
        let Some(addr) = crate::staticssl::find_validated(read_fn, lookup_fn, base, &executable_sections, &Pattern::parse(signature)) else {
            crate::hooks::report_diagnostic(format!("rustls static scan: encrypt ({label}) signature did not match this process"));
            continue;
        };
        crate::hooks::report_diagnostic(format!("rustls static scan: matched encrypt ({label}), addr=0x{addr:x}"));
        let target: Tls12EncryptFn = unsafe { std::mem::transmute(addr as *const core::ffi::c_void) };
        match unsafe { GenericDetour::<Tls12EncryptFn>::new(target, *hook_fn) } {
            Ok(hook) => match unsafe { hook.enable() } {
                Ok(()) => {
                    let _ = slot.set(hook);
                    crate::hooks::report_diagnostic(format!("hook installed and enabled: rustls encrypt ({label})"));
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for rustls encrypt ({label}): {e}")),
            },
            Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for rustls encrypt ({label}): {e}")),
        }
    }

    // `seal_in_place_append_tag` is a genuine last-resort fallback now,
    // not an independent anchor: every `aws_lc_rs` call path that
    // reaches it (TLS 1.3 GCM, TLS 1.3 ChaCha20Poly1305, TLS 1.2
    // ChaCha20Poly1305) is already intercepted first by one of the
    // higher anchors in `tls12_targets` above, which edit the message
    // before this function is ever called. Installing it unconditionally
    // alongside those was tried first and confirmed live to be a real
    // bug, not "harmless": once a higher anchor edits a message, the
    // *edited* content still flows down into this function with a
    // valid-looking shape (the real `ContentType` byte and `Prefixed
    // Payload` prefix get added by the higher anchor's own real
    // function, same as unedited traffic), so it fires a *second* time
    // on the same logical request -- visible live as every edited
    // request appearing twice. Only install it if at least one of those
    // three higher anchors failed to match (e.g. a different rustls/
    // aws-lc-rs version this project's signatures haven't been
    // confirmed against), so there's still some coverage rather than
    // none on a build where a higher signature doesn't transfer.
    let higher_anchors_cover_seal_append_tag =
        CHACHA_TLS12_HOOK.get().is_some() && AWS_LC_RS_TLS13_GCM_ENCRYPT_HOOK.get().is_some() && AWS_LC_RS_TLS13_CHACHA_ENCRYPT_HOOK.get().is_some();
    if higher_anchors_cover_seal_append_tag {
        crate::hooks::report_diagnostic(
            "rustls static scan: skipping encrypt (seal_in_place_append_tag) -- fully covered by higher aws_lc_rs anchors already".to_string(),
        );
    } else if let Some(addr) = crate::staticssl::find_validated(read_fn, lookup_fn, base, &executable_sections, &Pattern::parse(SEAL_APPEND_TAG_SIGNATURE)) {
        crate::hooks::report_diagnostic(format!(
            "rustls static scan: matched encrypt (seal_in_place_append_tag) [fallback], addr=0x{addr:x}"
        ));
        let target: SealAppendTagFn = unsafe { std::mem::transmute(addr as *const core::ffi::c_void) };
        match unsafe { GenericDetour::<SealAppendTagFn>::new(target, hooked_seal_append_tag) } {
            Ok(hook) => match unsafe { hook.enable() } {
                Ok(()) => {
                    let _ = SEAL_APPEND_TAG_HOOK.set(hook);
                    crate::hooks::report_diagnostic("hook installed and enabled: rustls encrypt (seal_in_place_append_tag) [fallback]".to_string());
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for rustls encrypt (seal_in_place_append_tag): {e}")),
            },
            Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for rustls encrypt (seal_in_place_append_tag): {e}")),
        }
    } else {
        crate::hooks::report_diagnostic(
            "rustls static scan: encrypt (seal_in_place_append_tag) signature did not match this process".to_string(),
        );
    }

    // Cross-app (MSVC-toolchain) signature transferability probe -- see
    // MSVC_UV_TLS13_ENCRYPT_CANDIDATE_SIGNATURE's own doc comment.
    // Diagnostic only: never edits, just confirms whether this candidate
    // address exists and fires on a non-GNU-toolchain rustls build.
    if let Some(addr) =
        crate::staticssl::find_validated(read_fn, lookup_fn, base, &executable_sections, &Pattern::parse(MSVC_UV_TLS13_ENCRYPT_CANDIDATE_SIGNATURE))
    {
        crate::hooks::report_diagnostic(format!(
            "rustls static scan: matched MSVC cross-app encrypt candidate [diagnostic only], addr=0x{addr:x}"
        ));
        let target: Tls13EncryptCandidateFn = unsafe { std::mem::transmute(addr as *const core::ffi::c_void) };
        match unsafe { GenericDetour::<Tls13EncryptCandidateFn>::new(target, hooked_msvc_uv_tls13_encrypt_candidate) } {
            Ok(hook) => match unsafe { hook.enable() } {
                Ok(()) => {
                    let _ = MSVC_UV_TLS13_ENCRYPT_CANDIDATE_HOOK.set(hook);
                    crate::hooks::report_diagnostic("hook installed and enabled: rustls MSVC cross-app encrypt candidate [diagnostic only]".to_string());
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for MSVC cross-app encrypt candidate: {e}")),
            },
            Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for MSVC cross-app encrypt candidate: {e}")),
        }
    } else {
        crate::hooks::report_diagnostic(
            "rustls static scan: MSVC cross-app encrypt candidate signature did not match this process".to_string(),
        );
    }

    // Decrypt (response) direction MSVC cross-app anchor -- see
    // MSVC_UV_TLS13_DECRYPT_CANDIDATE_SIGNATURE's own doc comment.
    //
    // Was briefly disabled for an isolation test (hypothesis: double-capture
    // interaction with the dispatcher below). Re-enabled: disabling it alone
    // did NOT fix the dispatcher's gibberish-mix symptom, ruling that theory
    // out. No reason to keep this known-good anchor off.
    {
        if let Some(addr) =
        crate::staticssl::find_validated(read_fn, lookup_fn, base, &executable_sections, &Pattern::parse(MSVC_UV_TLS13_DECRYPT_CANDIDATE_SIGNATURE))
    {
        crate::hooks::report_diagnostic(format!("rustls static scan: matched MSVC cross-app decrypt candidate, addr=0x{addr:x}"));
        let target: DecryptIncomingFn = unsafe { std::mem::transmute(addr as *const core::ffi::c_void) };
        match unsafe { GenericDetour::<DecryptIncomingFn>::new(target, hooked_msvc_uv_decrypt_candidate) } {
            Ok(hook) => match unsafe { hook.enable() } {
                Ok(()) => {
                    let _ = MSVC_UV_TLS13_DECRYPT_CANDIDATE_HOOK.set(hook);
                    crate::hooks::report_diagnostic("hook installed and enabled: rustls MSVC cross-app decrypt candidate".to_string());
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for MSVC cross-app decrypt candidate: {e}")),
            },
            Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for MSVC cross-app decrypt candidate: {e}")),
        }
    } else {
        crate::hooks::report_diagnostic(
            "rustls static scan: MSVC cross-app decrypt candidate signature did not match this process".to_string(),
        );
        }
    }

    // Universal decrypt dispatcher MSVC cross-app anchor. Attempts #1 (4-arg)
    // and #2 (3-arg, but trusting tag==0xff alone) were both live-tested and
    // confirmed wrong (garbled spam). Root cause found via a real decompile
    // comparison against candidate C (see hooked_msvc_uv_decrypt_dispatcher's
    // own doc comment): this function has a second, early-return passthrough
    // branch that also sets tag@0=0xff but with an unrelated struct layout,
    // gated on `self[0x4a] != 2`. Attempt #3 adds that same gate before
    // trusting the struct at all.
    {
        if let Some(addr) =
            crate::staticssl::find_validated(read_fn, lookup_fn, base, &executable_sections, &Pattern::parse(MSVC_UV_TLS13_DECRYPT_DISPATCHER_SIGNATURE))
        {
            crate::hooks::report_diagnostic(format!("rustls static scan: matched MSVC cross-app decrypt dispatcher, addr=0x{addr:x}"));
            let target: DecryptDispatcher3ArgFn = unsafe { std::mem::transmute(addr as *const core::ffi::c_void) };
            match unsafe { GenericDetour::<DecryptDispatcher3ArgFn>::new(target, hooked_msvc_uv_decrypt_dispatcher) } {
                Ok(hook) => match unsafe { hook.enable() } {
                    Ok(()) => {
                        let _ = MSVC_UV_TLS13_DECRYPT_DISPATCHER_HOOK.set(hook);
                        crate::hooks::report_diagnostic("hook installed and enabled: rustls MSVC cross-app decrypt dispatcher".to_string());
                    }
                    Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for MSVC cross-app decrypt dispatcher: {e}")),
                },
                Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for MSVC cross-app decrypt dispatcher: {e}")),
            }
        } else {
            crate::hooks::report_diagnostic(
                "rustls static scan: MSVC cross-app decrypt dispatcher signature did not match this process".to_string(),
            );
        }
    }
}

pub fn uninstall() {
    if let Some(hook) = DECRYPT_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = SEAL_APPEND_TAG_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = GCM_TLS12_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = CHACHA_TLS12_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = GCM_TLS12_RING_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = CHACHA_TLS12_RING_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = RING_TLS13_ENCRYPT_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = AWS_LC_RS_TLS13_GCM_ENCRYPT_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = AWS_LC_RS_TLS13_CHACHA_ENCRYPT_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = MSVC_UV_TLS13_ENCRYPT_CANDIDATE_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = MSVC_UV_TLS13_DECRYPT_CANDIDATE_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = MSVC_UV_TLS13_DECRYPT_DISPATCHER_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
}

//
// First attempt (superseded): hooked `ring::aead::algorithm::
// chacha20_poly1305_seal`, the lowest real, non-inlined function
// reachable at all -- a generic `Algorithm`-dispatch wrapper called only
// *indirectly* through a function-pointer table (no direct `call
// <addr>` anywhere to find via the usual objdump cross-reference
// search). That anchor sat in the same architecturally-risky position
// the `aws_lc_rs` TLS 1.3 anchor was in before *that* one got fixed by
// moving up a level -- and had the same consequence: confirmed live, a
// genuine shrinking edit still produced `BadRecordMac` even with the
// AAD length patched to match, because whatever owns the real length
// (the equivalent of `seal_in_place_append_tag`'s own cached-length
// bookkeeping) was invisible, inlined somewhere above it.
//
// Found the real fix by locating that caller: since the lower function
// is only reached indirectly, there's no direct-`call` cross-reference
// to find in a static disassembly at all -- the caller's address only
// ever exists on the stack, as a genuine return address, at the moment
// of the call. With no Frida/REA available this session (disconnected),
// found it anyway by reading the current RSP via `asm!` from inside a
// throwaway hook and scanning stack memory above it for a qword that
// both falls inside this module's own code range AND (confirmed via
// objdump) sits immediately after a real indirect `call *%rax`
// instruction. That caller turned out to be a genuine, real, *exported*
// function: `ring::crypto::ring::tls13::Tls13MessageEncrypter::encrypt`
// -- the actual `MessageEncrypter::encrypt` trait method itself, same
// category of anchor as `Tls12EncryptFn` already uses for TLS 1.2, and
// missed on the first pass only because its name doesn't follow the
// `Gcm`/`ChaCha20Poly1305`-prefixed naming the TLS 1.2 types use (`nm`
// was searched for those names specifically). Being a single, apparently
// cipher-agnostic type (one symbol, not one per cipher suite the way
// TLS 1.2's `Gcm`/`ChaCha20Poly1305MessageEncrypter` split is), this one
// hook likely covers BOTH of `ring`'s TLS 1.3 cipher suites, not just
// ChaCha20Poly1305 -- consistent with `nm` showing no separate `Tls13`
// type for AES-GCM at all.
//
// Confirmed via objdump to share `Tls12EncryptFn`'s exact calling
// convention and `OutboundPlainMessage` access pattern (`RCX`=sret,
// `RDX`=`&mut self`, `R8`=`&mut OutboundPlainMessage`, `R9`=`seq`;
// `[r8+0x10]` read directly as the plaintext length for the
// `OutboundChunks::Single` case, matching the SAME struct this module's
// TLS 1.2 investigation already corrected one objdump-only misreading
// of). Only new discovery here: after computing the length, it does
// `add $0x11,%rbx` (+17 = the AEAD tag + the trailing real `ContentType`
// byte TLS 1.3 always appends) before calling `PrefixedPayload::
// with_capacity` -- confirming this allocates its OWN buffer fresh from
// that computed capacity, exactly like `Tls12EncryptFn`'s anchors do,
// which is *why* growth is expected to be safe here, unlike the
// lower, now-superseded anchor.
//
// `msg.typ` (offset `0x20`, same compact 0-indexed discriminant the
// TLS 1.2 investigation already decoded -- `ApplicationData`=3, not the
// wire byte `0x17`) IS genuinely trustworthy here, unlike at every
// *other* TLS 1.3 anchor in this module (`hooked_seal_append_tag`, the
// `aws_lc_rs` request-direction anchor, and `hooked_decrypt_incoming`
// on the read side) -- confirmed live, not assumed: a first attempt
// here guessed, by analogy with those other anchors, that TLS 1.3's
// trailing-real-`ContentType`-byte masking would already be in effect
// and filtered on that instead, and silently rejected every real call
// (the trailing byte of `in_out` at this level is just the message's
// own real content, e.g. a literal `\n`, confirmed live via a dumped
// preview). This function is what *performs* that masking (appending
// the real `ContentType` byte and growing into the capacity the `+0x11`
// computation reserved for it, as part of its own real work, after this
// hook's own edit point) -- it hasn't happened yet when this hook runs,
// so `msg.typ` is still the real, unmasked value. No re-appending needed
// either: the real function does that itself, from its own unchanged
// `msg.typ`, exactly like `Tls12EncryptFn`'s hooks don't need to touch
// `msg.typ` at all.
// Turns out `RingTls13EncryptFn`'s shape (`sret, &mut self, &mut
// OutboundPlainMessage, seq`, no stack args) and the logic this hook
// needs are BOTH identical to `Tls12EncryptFn`/`hooked_tls12_encrypt` --
// same struct, same `msg.typ`-at-offset-`0x20` trustworthiness, same
// "real function allocates fresh, any length is safe" reasoning. Reused
// directly rather than duplicated; only new signatures and thin wrapper
// functions are needed per target below.
//
// Applying the stack-scan technique to `aws_lc_rs`'s own TLS 1.3 anchor
// (`hooked_seal_append_tag`) the same way found that an earlier
// session's "concrete encrypt() is dead code, zero call sites" finding
// for `aws_lc_rs` is now STALE for this build -- `GcmMessageEncrypter::
// encrypt` and `AeadMessageEncrypter::encrypt` (the TLS 1.3 ChaCha20Poly1305
// type's real name -- confirmed via the rustls source, not
// `ChaCha20Poly1305MessageEncrypter` the way TLS 1.2's is) are BOTH
// real, exported, non-inlined functions in the current build (inlining
// decisions can shift between builds for reasons unrelated to the code
// being hooked, e.g. unrelated crate-graph/feature changes -- a "dead
// code" finding is a snapshot, not a permanent fact, and is worth
// rechecking with this technique before accepting a growth limitation
// as final). This makes `hooked_seal_append_tag`'s own growth
// limitation on this path entirely moot -- these two higher anchors
// fire and fully handle the edit *before* `seal_in_place_append_tag` is
// ever reached, same supersession relationship `Tls12EncryptFn`'s
// anchors already have over the lower-level AWS-LC-internal functions.
// `hooked_seal_append_tag`/`SealAppendTagFn` are kept as a genuine
// last-resort fallback (`install()` only installs it when at least one
// of the three higher anchors that route through it failed to match),
// not unconditionally -- a first attempt installed it unconditionally
// alongside these higher anchors on the reasoning that it'd be
// "harmless since they intercept first." Confirmed live to be a real
// bug instead: once a higher anchor edits a message, the edited content
// still has a valid-looking shape by the time it reaches this lower
// function (the real `ContentType` byte and the rest of `Prefixed
// Payload`'s structure get filled in by the higher anchor's own real
// function, same as unedited traffic would), so it fires a *second*
// time on the same logical request -- every edited request was
// visibly appearing twice in the engine.
//
// Both aws_lc_rs functions have a BYTE-FOR-BYTE IDENTICAL prologue up to
// the point they diverge (confirmed via objdump: same stack frame
// `0xb0`, same register choices) -- same signature-collision risk this
// module's own TLS 1.2 investigation already hit once with `aws_lc_rs`'s
// `tls12`/`tls13` GCM `seal_scatter` siblings. Both signatures here are
// extended past the divergence point (the `movsd xmm6,[rdi+0x20]` vs
// `[rdi+0x18]` instruction right after the shared `PrefixedPayload::
// with_capacity` call, which has its own relative-displacement bytes
// wildcarded since the two functions sit at different addresses).
static RING_TLS13_ENCRYPT_HOOK: OnceLock<GenericDetour<Tls12EncryptFn>> = OnceLock::new();
static AWS_LC_RS_TLS13_GCM_ENCRYPT_HOOK: OnceLock<GenericDetour<Tls12EncryptFn>> = OnceLock::new();
static AWS_LC_RS_TLS13_CHACHA_ENCRYPT_HOOK: OnceLock<GenericDetour<Tls12EncryptFn>> = OnceLock::new();

/// Entry prologue of `ring::crypto::ring::tls13::Tls13MessageEncrypter::
/// encrypt`, confirmed via `nm`/objdump on this project's own
/// `echo-client.exe`.
const RING_TLS13_ENCRYPT_SIGNATURE: &str =
    "41 57 41 56 41 54 56 57 55 53 48 81 EC 80 00 00 00 4D 89 CF 4D 89 C6 48 89 D7 49 8B 40 10 49 8B 58 18 48 29 C3 49 83 38 00";

/// Entry prologue of `aws_lc_rs::tls13::GcmMessageEncrypter::encrypt`.
/// Shares a byte-for-byte identical prefix with
/// `AWS_LC_RS_TLS13_CHACHA_ENCRYPT_SIGNATURE` below (confirmed via
/// objdump: same stack frame `0xb0`, same register choices -- the same
/// signature-collision risk this module's own TLS 1.2 investigation
/// already hit once with `aws_lc_rs`'s `tls12`/`tls13` GCM
/// `seal_scatter` siblings), so this is extended past the divergence
/// point with the `movsd xmm6,[rdi+0x20]` unique to this one (`?? ?? ??
/// ??` wildcards the preceding `call PrefixedPayload::with_capacity`
/// instruction's own relative-displacement bytes -- same real target,
/// different byte values at each call site's own address).
const AWS_LC_RS_TLS13_GCM_ENCRYPT_SIGNATURE: &str = "41 57 41 56 41 54 56 57 55 53 48 81 EC B0 00 00 00 \
     0F 29 BC 24 A0 00 00 00 0F 29 B4 24 90 00 00 00 4D 89 CF 4D 89 C4 48 89 D7 49 8B 40 10 \
     49 8B 58 18 48 29 C3 49 83 38 00 48 89 CE 48 0F 44 D8 48 83 C3 11 4C 8D 74 24 58 4C 89 F1 \
     48 89 DA E8 ?? ?? ?? ?? F2 0F 10 77 20";

/// Entry prologue of `aws_lc_rs::tls13::AeadMessageEncrypter::encrypt`
/// (the real name of the TLS 1.3 ChaCha20Poly1305 concrete type --
/// confirmed via the rustls source, not `ChaCha20Poly1305MessageEncrypter`
/// the way TLS 1.2's own type is named). Same shared prefix as
/// `AWS_LC_RS_TLS13_GCM_ENCRYPT_SIGNATURE` -- see its own doc comment --
/// extended with the diverging `movsd xmm6,[rdi+0x18]` instead.
const AWS_LC_RS_TLS13_CHACHA_ENCRYPT_SIGNATURE: &str = "41 57 41 56 41 54 56 57 55 53 48 81 EC B0 00 00 00 \
     0F 29 BC 24 A0 00 00 00 0F 29 B4 24 90 00 00 00 4D 89 CF 4D 89 C4 48 89 D7 49 8B 40 10 \
     49 8B 58 18 48 29 C3 49 83 38 00 48 89 CE 48 0F 44 D8 48 83 C3 11 4C 8D 74 24 58 4C 89 F1 \
     48 89 DA E8 ?? ?? ?? ?? F2 0F 10 77 18";

// Cross-app signature transferability investigation (uv.exe, MSVC-built,
// same rustls 0.23.46 / aws-lc-rs 1.18.0 as this project's own
// GNU-toolchain echo-client.exe fixture): confirmed ALL signatures above
// fail to match an independently MSVC-compiled binary, even at an
// identical dependency version -- toolchain codegen differences, not
// just version skew, defeat exact-byte signatures. Found this candidate
// via a cheaper method than redoing the full RE pass: hooked a
// statically-confirmed-real `AES_encrypt` single-block primitive
// (found via raw AES-NI opcode scanning, independent of any symbol
// names) with Frida in a live `uv pip install` run, took a native
// backtrace on hit, and walked the real caller chain back to this
// function via objdump. Structurally consistent with
// `GcmMessageEncrypter::encrypt` (reads an `OutboundChunks`-shaped
// struct -- tag byte @0, length @9 -- reserves 16 zeroed bytes for the
// AEAD tag, calls directly into an aws-lc-rs seal wrapper) but NOT
// independently confirmed via decompilation (Ghidra's REA bridge never
// completed analysis on this binary during that investigation -- see
// the `rustls_msvc_crossapp_signatures` memory note). Its real
// calling convention is also NOT the 4-arg `(sret, self, msg, seq)`
// shape every other anchor above uses: register allocation differs
// enough from the GNU build that this one spans 7 scalar arguments
// (4 in registers, 3 on the stack) with the message struct pointer
// landing in the 4th register arg rather than being passed as a single
// struct reference. Given that real uncertainty, this is wired in as a
// diagnostic beacon ONLY -- it reads enough to log a confirmation line,
// but always calls through completely unmodified, never edits. Promote
// it to a real editing anchor (matching the `hooked_tls12_encrypt`
// pattern) only after confirming live against real `uv.exe` traffic
// that the struct-field reads above are actually correct.
// CONFIRMED via real Ghidra decompilation (standalone analyzeHeadless +
// a postScript, working around REA's broken Windows Ghidra bridge --
// see the `rustls_msvc_crossapp_signatures` memory note) that this
// function takes exactly 7 parameters, not 8 -- the `[rsp+0x120]`
// reading from manual static analysis was a real counting error in an
// earlier pass at this investigation, corrected here.
//
// Real roles, confirmed from the decompiled C:
// - a1 (rcx): sret-style result output. Tag byte @0 (0=success,
//   1=error), with further fields @1/@9 populated on success.
// - a2 (rdx): a `self`-like key/algorithm object, vtable-dispatched
//   (passed through to the aws-lc-rs seal wrapper, which calls through
//   its own vtable at +0x30).
// - a3 (r8): a reference struct used only for a capacity bounds check
//   (`*(u64*)(a3+0x10) < needed_len`).
// - msg (r9): NOT the message payload -- when its tag byte is nonzero
//   (which is what every live call this session showed), it's a
//   12-byte INLINE nonce/IV (tag@0, 8 bytes @1, 4 bytes @9, packed
//   into a stack-local nonce struct and passed to the seal wrapper).
//   When tag==0, a *different* code path runs instead (calls into
//   what looks like implicit-nonce-from-sequence-number derivation).
// - a5/a6: passed straight through to the seal wrapper, uninterpreted
//   here (plausibly AAD-related).
// - a7: **the real plaintext/output buffer** -- a growable-`Vec<u8>`-
//   shaped triple read as `*const u64`: `[0]`=capacity, `[1]`=data
//   pointer, `[2]`=length. The function reads `a7[2]` as the EXISTING
//   content length at entry (before this call does anything), then
//   reserves 16 more zeroed bytes right after it for the AEAD tag.
//   That means `a7[1][0..a7[2]]`, read at hook entry before calling
//   through, is the real pre-encryption plaintext.
type Tls13EncryptCandidateFn = unsafe extern "system" fn(
    *mut core::ffi::c_void, // rcx: sret-style result output
    *mut core::ffi::c_void, // rdx: self-like key/algorithm object (vtable-dispatched)
    *mut core::ffi::c_void, // r8: capacity-check reference struct
    *const u8,              // r9: inline nonce/IV struct (tag byte @0, 12 bytes @1..13) when tag != 0
    u64,                    // stack arg 5: passed through to the seal wrapper, uninterpreted
    u64,                    // stack arg 6: passed through to the seal wrapper, uninterpreted
    *mut core::ffi::c_void, // stack arg 7: the real output buffer -- [0]=cap [1]=data ptr [2]=len
);

static MSVC_UV_TLS13_ENCRYPT_CANDIDATE_HOOK: OnceLock<GenericDetour<Tls13EncryptCandidateFn>> = OnceLock::new();

const MSVC_UV_TLS13_ENCRYPT_CANDIDATE_SIGNATURE: &str = "41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC A8 00 00 00 \
     4C 89 C8 48 8B BC 24 20 01 00 00 4C 8B 4F 10 49 83 F9 04 \
     0F 86 44 01 00 00 48 89 CE 4D 8D 79 FB 4D 3B 78 10 0F 87 \
     4F 01 00 00 48 89 D3";

/// Real editing anchor (promoted from diagnostic-only after confirming the
/// struct layout via actual Ghidra decompilation -- see this type's own
/// doc comment above, and the `rustls_msvc_crossapp_signatures` memory
/// note's "Session 3" writeup). `a7` is the real pre-encryption plaintext
/// buffer: a growable-`Vec<u8>`-shaped triple read as `*mut u64`
/// (`[0]`=capacity, `[1]`=data pointer, `[2]`=length).
///
/// Editing strategy: overwrite the buffer's content IN PLACE and update
/// its length field, but only when the edited content fits within the
/// EXISTING capacity (`edited.len() <= cap`). Growing past that would
/// mean allocating replacement memory ourselves that `uv.exe`'s own
/// allocator would eventually need to free when the `Vec` is dropped --
/// unsafe across a DLL boundary without confirming the two processes'
/// allocators are truly compatible, so declined for now (matching this
/// project's existing caution for other uncertain-growth cases, e.g.
/// `SealAppendTagFn`'s own documented limitation). This is NOT a limit on
/// shrinking or same-length edits, which are always safe since they never
/// need more memory than what's already allocated. The real function's
/// own logic already handles growing the allocation itself afterward (for
/// the 16-byte AEAD tag it appends), using its own allocator correctly,
/// regardless of how much spare capacity our own edit leaves behind.
unsafe extern "system" fn hooked_msvc_uv_tls13_encrypt_candidate(
    a1: *mut core::ffi::c_void,
    a2: *mut core::ffi::c_void,
    a3: *mut core::ffi::c_void,
    msg: *const u8,
    a5: u64,
    a6: u64,
    a7: *mut core::ffi::c_void,
) {
    let call = || crate::hooks::wait_for_hook(&MSVC_UV_TLS13_ENCRYPT_CANDIDATE_HOOK).call(a1, a2, a3, msg, a5, a6, a7);
    if a7.is_null() {
        return call();
    }
    let a7_words = a7 as *mut u64;
    let cap = *a7_words;
    let data_ptr = *(a7_words.add(1)) as *mut u8;
    let len = *(a7_words.add(2)) as usize;
    if data_ptr.is_null() || len == 0 {
        return call();
    }
    let original = std::slice::from_raw_parts(data_ptr, len).to_vec();
    let Some(socket) = crate::hooks::thread_last_socket() else {
        return call();
    };
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(socket.0 as usize);
    let Some(edited) =
        capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::Rustls, original, order_guard)
    else {
        return call();
    };
    if edited.len() as u64 > cap {
        crate::hooks::report_diagnostic(
            "rustls MSVC uv.exe encrypt anchor: edit exceeds existing buffer capacity, declining (growth not yet supported for this anchor)"
                .to_string(),
        );
        return call();
    }
    std::ptr::copy_nonoverlapping(edited.as_ptr(), data_ptr, edited.len());
    *(a7_words.add(2)) = edited.len() as u64;
    if edited.len() != len {
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ClientToServer, Source::Rustls, edited.clone());
    }
    call()
}

// Decrypt (response) direction MSVC cross-app anchor -- `uv.exe`'s
// `GcmMessageDecrypter::decrypt` equivalent, found and decompiled the
// same way as the encrypt candidate above (see its own doc comment and
// the `rustls_msvc_crossapp_signatures` memory note's "Session 3"
// writeup). Confirmed via real Ghidra decompilation: decrypts in place,
// then scans backward from the end of the buffer skipping zero padding
// for the real (TLS 1.3 inner) `ContentType` byte -- the exact same
// trailing-padding-and-real-type-at-the-end design this project's own
// GNU-build `decrypt_incoming` anchor handles. Remarkably, BOTH the
// input struct (`{ptr@0, len@8}`) and the output/result struct
// (`tag@0`, `data_ptr@8`, `len@0x10`, real `ContentType` byte@0x19) are
// byte-for-byte IDENTICAL in layout to the GNU build's -- only the
// calling convention needed re-deriving, and it turns out to match
// `DecryptIncomingFn`'s existing 4-arg `(sret, self, payload_ptr, u64)`
// shape exactly, so this reuses `hooked_decrypt_incoming`'s logic
// directly rather than duplicating it.
static MSVC_UV_TLS13_DECRYPT_CANDIDATE_HOOK: OnceLock<GenericDetour<DecryptIncomingFn>> = OnceLock::new();

const MSVC_UV_TLS13_DECRYPT_CANDIDATE_SIGNATURE: &str = "41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC A8 00 00 00 \
     48 89 C8 49 8B 58 08 48 83 FB 10 0F 82 27 02 00 00 48 89 \
     44 24 70 49 0F C9 8A 42 20 88 44 24 52 8A 42 21 88 44 24 \
     53 8A 42 22 88 44";

unsafe extern "system" fn hooked_msvc_uv_decrypt_candidate(
    sret: *mut u8,
    self_ptr: *mut core::ffi::c_void,
    payload_ptr: *mut core::ffi::c_void,
    seq: u64,
) {
    hooked_decrypt_incoming(&MSVC_UV_TLS13_DECRYPT_CANDIDATE_HOOK, sret, self_ptr, payload_ptr, seq)
}

// Live-confirmed real traffic that candidate C above doesn't catch
// everything -- most outbound chunks fell through to ReflectHook's raw
// PlainSocket capture (still-encrypted ciphertext, confirmed via the
// `17 03 03 ...` TLS record header), meaning other cipher suites
// (plausibly ChaCha20Poly1305) are in play that C's own GCM-specific
// signature doesn't match. Re-examining candidate A's decompile
// (`0x140775720`) shows it's architecturally the REAL universal
// dispatcher: `if (vtable_fn_ptr == FUN_14103a8a0 /* == candidate C */)
// { ...inlined GCM fast path... } else { call through the vtable
// pointer }` -- the compiler's own devirtualization, matching this
// project's GNU-build `decrypt_incoming` design exactly (one shared
// entry point regardless of cipher).
//
// FIRST attempt at this got live-confirmed WRONG: reused
// `DecryptIncomingFn`'s 4-arg shape (matching candidates B/C) on the
// architectural-parallel assumption, producing garbled output on real
// traffic once installed. Re-checked the raw disassembly by hand
// (not trusting Ghidra's own decompile, which had already flagged
// uncertainty here by only cleanly recovering 3 parameters): BOTH of
// this function's branches (the inlined fast path AND the early
// pass-through return) only ever read `rcx`/`rdx`/`r8` -- `r9` is
// immediately overwritten with a saved copy of `rdx` right at entry
// (`mov %rdx,%r9`) and never read as an incoming argument anywhere.
// The "sequence number" this function needs for its nonce comes from a
// field *inside* `self` (`0x40(%rdx)`), not a 4th parameter the way
// candidates B/C take it explicitly. **This function genuinely takes
// only 3 arguments**: `(sret, self_ptr, payload_ptr)` -- no `u64 seq`.
// Confirmed structurally too: the output struct layout (tag@0,
// data_ptr@8, len@0x10/`+0x18` as u16, a u32 @0x1a) matches the GNU
// `decrypt_incoming` shape closely enough to reuse the same read
// offsets, just via a dedicated 3-arg hook function instead of
// `DecryptIncomingFn`'s 4-arg one (kept separate rather than forcing a
// shared abstraction across two genuinely different calling
// conventions).
type DecryptDispatcher3ArgFn = unsafe extern "system" fn(*mut u8, *mut core::ffi::c_void, *mut core::ffi::c_void);

static MSVC_UV_TLS13_DECRYPT_DISPATCHER_HOOK: OnceLock<GenericDetour<DecryptDispatcher3ArgFn>> = OnceLock::new();

const MSVC_UV_TLS13_DECRYPT_DISPATCHER_SIGNATURE: &str = "41 57 41 56 41 55 41 54 56 57 55 53 48 81 EC 48 01 00 00 \
     80 7A 4A 02 0F 85 10 03 00 00 49 89 D1 48 89 8C 24 88 00 \
     00 00 48 8B 7A 40 49 8B 70 08 48 8B 52 20 49 8B 41 28 48 \
     8B 40 18 48 8D 0D 3D";

unsafe extern "system" fn hooked_msvc_uv_decrypt_dispatcher(sret: *mut u8, self_ptr: *mut core::ffi::c_void, payload_ptr: *mut core::ffi::c_void) {
    // Real root cause of the garbled-output bug (found via a proper decompile
    // of this function, compared field-by-field against candidate C's known-
    // good layout): this function has TWO branches that both set tag@0=0xff,
    // not one. The genuine AEAD-decrypt success path matches candidate C's
    // struct exactly. But there's also an early-return passthrough branch,
    // taken whenever `self[0x4a] != 2` (this is literally the signature's own
    // leading `cmp byte [rdx+0x4a], 2` instruction), which ALSO sets tag=0xff
    // but fills the rest of the struct with unrelated fields copied straight
    // from the input payload struct -- not real decrypted data. Our tag==0xFF
    // check alone can't tell the two branches apart, so garbage occasionally
    // slipped past the content-type/none-niche filters by sheer chance and
    // got treated as real plaintext. Fix: gate on the same condition the real
    // function itself branches on, read BEFORE the call-through (self is
    // read-only input, unaffected by the call).
    let is_real_aead_path = !self_ptr.is_null() && *(self_ptr as *const u8).add(0x4a) == 2;
    let in_len = (!payload_ptr.is_null()).then(|| *(payload_ptr.add(8) as *const u64) as usize);
    crate::hooks::wait_for_hook(&MSVC_UV_TLS13_DECRYPT_DISPATCHER_HOOK).call(sret, self_ptr, payload_ptr);
    if !is_real_aead_path {
        return;
    }
    if *sret != 0xFF {
        return;
    }
    let none_niche = *(sret.add(0x1a) as *const u16);
    if none_niche == 0xFFFF {
        return;
    }
    const CONTENT_TYPE_APPLICATION_DATA: u8 = 0x17;
    if *sret.add(0x19) != CONTENT_TYPE_APPLICATION_DATA {
        return;
    }
    let data_ptr = *(sret.add(0x08) as *const *mut u8);
    let len = *(sret.add(0x10) as *const u64) as usize;
    if data_ptr.is_null() || len == 0 {
        return;
    }
    let original = std::slice::from_raw_parts(data_ptr, len).to_vec();
    // Same connection-entry UX gap fix as `hooked_decrypt_incoming` --
    // key by the real socket handle so this unifies with the encrypt
    // side's Connections-panel entry instead of showing separately.
    let identity_key = crate::hooks::thread_last_socket().map(|s| s.0 as usize).unwrap_or(self_ptr as usize);
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key);
    // Read-only diagnostics mode (isolation test) found that the apparent
    // "gibberish" was mostly the expected binary portions of real wheel/zip
    // content (readable file paths like `functorch/__init__.py` turned up
    // correctly, interleaved with high-entropy compressed bytes -- exactly
    // what a genuine zip stream looks like raw). Re-enabled write-back on
    // that basis.
    let Some(edited) =
        capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::Rustls, original, order_guard)
    else {
        return;
    };
    let capacity = in_len.unwrap_or(len).max(len);
    let written = edited.len().min(capacity);
    std::ptr::copy_nonoverlapping(edited.as_ptr(), data_ptr, written);
    if written != len {
        *(sret.add(0x10) as *mut u64) = written as u64;
    }
    if edited.len() > len {
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ServerToClient, Source::Rustls, edited[..written].to_vec());
    }
}

/// The signature table now lives in `signatures/rustls.json`: this fails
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
    assert_eq!(KNOWN_SIGNATURES[0].label, "rustls-0.23.46-x64");
    assert!(KNOWN_SIGNATURES[0].decrypt_incoming.starts_with("41 56 56 57 53 48 81 EC"));
    assert!(KNOWN_SIGNATURES.iter().all(|s| crate::signatures::is_valid_pattern(&s.decrypt_incoming)));
    }
}
