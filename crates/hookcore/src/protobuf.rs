//! Hooks `google::protobuf::MessageLite::SerializeToArray`/
//! `ParseFromArray` -- the lowest-level PUBLIC, non-templated entry
//! points every protobuf message's serialize/parse call eventually
//! funnels through, regardless of the message's own concrete .proto
//! schema. A genuinely different CATEGORY of hook from every other
//! module in this project: every other hook sits at a TRANSPORT-layer
//! plaintext boundary (TLS/QUIC encrypt-decrypt); this one sits at an
//! APPLICATION-layer serialization boundary, independent of whatever
//! transport (if any) carries the resulting bytes afterward. See
//! `shared::Source::Protobuf`'s own doc comment for the full framing.
//!
//! ```cpp
//! bool MessageLite::SerializeToArray(void* data, int size) const;
//! bool MessageLite::ParseFromArray(const void* data, int size);
//! ```
//! Both return `true`/`false` for success/failure. `SerializeToArray`
//! is `const` (reads `*this`, writes `data`); `ParseFromArray` is
//! non-`const` (mutates `*this`, reads `data`) -- confirmed by reading
//! `message_lite.h`/`.cc` directly, not guessed. `SerializeToString`/
//! `ParseFromString` (the `std::string`-based overloads, arguably more
//! commonly used in idiomatic C++) are a DIFFERENT, separate code path
//! -- confirmed by reading `message_lite.cc`: `SerializeToString` does
//! NOT call `SerializeToArray` internally, it goes through a private
//! `AppendToString`/`SerializeToArrayImpl` helper instead, and
//! `ParseFromString`/`ParseFromArray` both call a shared private
//! template (`ParseFrom<kParse>`) neither of which this module hooks.
//! **Known gap, not silently assumed covered**: code that exclusively
//! uses the string-based overloads is NOT captured by this module yet.
//!
//! **Discovery**: no prebuilt Windows binary of libprotobuf could be
//! used at all -- see this crate's own `testapps/protobuf-echo-fixture/
//! build.sh` module doc for the full story (the real MSYS2 package,
//! `mingw-w64-x86_64-protobuf`, failed to even LOAD standalone on this
//! machine with `STATUS_ENTRYPOINT_NOT_FOUND`, root-caused to Windows'
//! DLL search order finding an incompatible `libstdc++-6.dll`/
//! `libgcc_s_seh-1.dll` elsewhere on PATH before the one actually
//! meant to pair with it). Built protobuf completely from real
//! upstream source instead (CMake fetches its own matching abseil-cpp
//! automatically), statically linked into this project's own fixture
//! -- same "own fixture, never stripped, `nm` gives real function
//! addresses directly, zero RE needed" shape as `mbedtls.rs`/
//! `wolfssl.rs`/`lsquic.rs`. **Scope**: this project's own fixture
//! only so far, same caveat those three carry -- most real-world apps
//! statically link protobuf too, and RVAs are confirmed per-exact-
//! binary, not even stable between this fixture's own client.exe and
//! server.exe despite being built from the identical source by the
//! identical invocation (same "RVA is per-exact-build" precedent as
//! Electron/lsquic). A genuine real-world byte-signature scan
//! (the "more dynamic fetcher" this project's own convention reaches
//! for once a hardcoded RVA table stops generalizing) is a real,
//! explicitly-deferred follow-up, not done this round.
//!
//! **Capability shape is asymmetric between the two hooks, same
//! spirit as `OpenSslGcmRecord`'s own capacity-limited exception**:
//! - `SerializeToArray` writes into a buffer the CALLER already
//!   allocated at a FIXED size (computed from `ByteSizeLong()` before
//!   the call) -- this hook therefore calls through FIRST (letting the
//!   real serialization happen), then edits the resulting output bytes
//!   in place, same "call real function first, inspect/edit output
//!   after" shape as every `open`/decrypt-style hook elsewhere in this
//!   project. Growth beyond the caller's fixed `size` is declined
//!   (would overflow their buffer); shrink is padded back to `size` so
//!   the caller's own (unchanged, since we can't reach into their
//!   stack frame) length variable stays valid -- **NOT a zero-fill**.
//!   An earlier version of this hook DID zero-fill the gap, the same
//!   way every other `seal`-style shrink hook in this project pads its
//!   own wire format; confirmed live that this is WRONG for protobuf
//!   specifically and genuinely breaks real parsing, not just a
//!   theoretical concern: QUIC's own PADDING frame makes byte `0x00` a
//!   real, spec-legal "ignore me" marker, but protobuf has no such
//!   convention at all -- a trailing `0x00` decodes as a literal tag
//!   for field number 0 (invalid), and a real `ParseFromArray` call on
//!   the other end correctly rejected the WHOLE message over it. Fixed
//!   by `protobuf_padding_field` -- one or more real, spec-legal
//!   trailing "unknown field"s (field 2, wire type LEN, an over-long
//!   varint encoding of length 0, CHAINED as many times as needed
//!   since a single field's own length varint is only safe up to 5
//!   bytes -- see that function's own doc comment for the two wrong
//!   guesses this corrects) that a correct parser skips rather than
//!   chokes on, same role QUIC's own PADDING frame plays, just
//!   protobuf's own equivalent construct rather than a borrowed one.
//!   Below a 2-byte floor (the smallest
//!   any valid additional field can possibly encode to), the edit is
//!   declined rather than forced through.
//! - `ParseFromArray` takes a `(data, size)` pair the CALLER merely
//!   owns, never writes to -- this hook therefore captures/edits those
//!   bytes BEFORE calling through, and calls the real function with
//!   its OWN buffer and length instead of the original ones. Growth
//!   AND shrink both apply cleanly here: nothing downstream depends on
//!   the original `size` value the way `SerializeToArray`'s caller
//!   depends on its own `size` variable.
//!
//! **Connection identity**: same `thread_last_socket()`/
//! `mark_tls_wrapped_socket` fix every TLS/QUIC hook in this project
//! needs (this fixture sends serialized bytes over a plain TCP socket,
//! which the existing `PlainSocket` hook would otherwise ALSO capture
//! as a raw duplicate) -- applied from the start here, not found as
//! yet another instance of the same gap.

use crate::staticssl::{safe_read, ReadProcessMemoryFn, RtlLookupFunctionEntryFn};
use retour::GenericDetour;
use shared::{Direction, Source};
use std::ffi::c_void;
use std::sync::OnceLock;
use windows::core::PCSTR;
use windows::Win32::System::LibraryLoader::GetModuleHandleA;

type SerializeToArrayFn = unsafe extern "system" fn(this: *const c_void, data: *mut u8, size: i32) -> bool;
type ParseFromArrayFn = unsafe extern "system" fn(this: *mut c_void, data: *const u8, size: i32) -> bool;

#[derive(serde::Deserialize)]
struct KnownBuild {
    label: String,
    #[serde(with = "crate::signatures::hex_usize")]
    serialize_rva: usize,
    #[serde(with = "crate::signatures::hex_usize")]
    parse_rva: usize,
    serialize_direction: Direction,
    parse_direction: Direction,
    // Per-entry, NOT shared constants -- confirmed live testing v21.12
    // (2022) alongside v37.0 (2026, current): `SerializeToArray`/
    // `ParseFromArray`'s own real exported names are stable across
    // that 4+ year gap (same "RE once, re-validate the real symbol
    // name forever" category as every zero-RE source in this
    // project), but the COMPILED BYTES at each RVA are genuinely
    // DIFFERENT per version (unlike lsquic.rs's own two entries, which
    // share one prologue pair because both reuse the exact same
    // BoringSSL build) -- protobuf's own code for these two functions
    // actually changed shape across versions, so each build needs its
    // own prologue to validate against.
    #[serde(with = "crate::signatures::hex_bytes")]
    serialize_prefix: Vec<u8>,
    #[serde(with = "crate::signatures::hex_bytes")]
    parse_prefix: Vec<u8>,
}

/// RVAs read directly via `nm` against this project's own from-source
/// builds (see module doc) -- mechanical, not RE'd. `image_base` for
/// every entry is the fixed MinGW default `0x140000000` (confirmed via
/// `objdump -p`, every binary), already subtracted out.
static KNOWN_BUILDS: std::sync::LazyLock<Vec<KnownBuild>> = std::sync::LazyLock::new(|| {
    crate::signatures::load("protobuf", include_str!("../../../signatures/protobuf.json"))
});

static SERIALIZE_HOOK: OnceLock<GenericDetour<SerializeToArrayFn>> = OnceLock::new();
static PARSE_HOOK: OnceLock<GenericDetour<ParseFromArrayFn>> = OnceLock::new();
static SERIALIZE_DIRECTION: OnceLock<Direction> = OnceLock::new();
static PARSE_DIRECTION: OnceLock<Direction> = OnceLock::new();

/// Builds a trailing, protobuf-spec-legal "unknown field" filler of
/// EXACTLY `pad_len` bytes, appended after real edited content to pad
/// a shrunk `SerializeToArray` buffer back to its caller-fixed size.
/// **Real correction, found live, TWICE**: an earlier version of this
/// hook zero-filled the gap the way every other `seal`-style shrink
/// hook in this project does for its own wire format -- that's WRONG
/// for protobuf specifically. QUIC's own PADDING frame makes byte
/// `0x00` a real, spec-defined "ignore me" marker; protobuf has no
/// such convention at all -- a trailing `0x00` byte is read as a
/// literal tag for field number 0, which is invalid, and a correct
/// parser rejects the WHOLE message over it (confirmed live: a real
/// shrink test produced a genuine `ParseFromArray failed`).
///
/// The FIRST fix attempt -- one trailing field whose own LENGTH
/// varint was made OVER-LONG (protobuf's LEB128-style varints legally
/// permit non-minimal encodings) to consume the entire padding budget
/// in one go -- was ALSO wrong, caught TWICE by testing real shrinks
/// live rather than trusting the fix on paper. First guess (a 10-byte
/// cap, 64 bits / 7 bits per byte) was itself wrong too, found by
/// bisecting a standalone parse test varint-byte-count by varint-byte-
/// count: the REAL cutoff is a 5-byte length varint (1-5 bytes: parses
/// fine; 6+: a real `ParseFromArray` rejects it every time, confirmed
/// live) -- i.e. a LEN-type field's own length is decoded as a 32-bit
/// value (5 * 7 = 35 bits, enough for 32), not the full 64-bit range
/// an ordinary varint-typed field VALUE gets. Fixed by CHAINING
/// multiple separate padding fields instead, each individually within
/// this tighter 6-byte-total (1 tag + 5 varint bytes) cap, repeated as
/// many times as the total padding budget needs -- confirmed live
/// afterward with the exact 18-byte case that broke both earlier
/// versions.
///
/// Uses field number 2, wire type 2 (LEN) for every chunk -- a real,
/// if small, collision risk against a top-level message that happens
/// to ALSO define field 2 as that same wire type is NOT ruled out (an
/// honest caveat, not swept under the rug; this project's own fixture
/// only ever defines field 1). Returns `None` for `pad_len < 2` -- the
/// absolute floor for ANY valid protobuf field (a 1-byte tag plus at
/// least 1 byte of payload), genuinely unsolvable below that; the
/// caller declines the edit entirely in that case rather than writing
/// something that corrupts the message.
fn protobuf_padding_field(pad_len: usize) -> Option<Vec<u8>> {
    if pad_len < 2 {
        return None;
    }
    // 1 tag byte + up to 5 varint bytes = 6: a LEN-type field's own
    // length is decoded as a 32-bit value (5 * 7 = 35 bits), confirmed
    // live by bisecting varint byte count directly -- NOT the 10-byte
    // (64-bit) cap an ordinary varint-typed field's VALUE gets. See
    // this function's own doc comment for the two wrong guesses this
    // corrects.
    const MAX_FIELD: usize = 6;
    fn emit_field(out: &mut Vec<u8>, field_len: usize) {
        debug_assert!((2..=MAX_FIELD).contains(&field_len));
        out.push(0x12); // field 2, wire type 2 (LEN)
        for _ in 0..field_len - 2 {
            out.push(0x80); // overlong varint continuation byte, payload 0
        }
        out.push(0x00); // final varint byte: no continuation, payload 0 -> length 0
    }
    let mut out = Vec::with_capacity(pad_len);
    let mut remaining = pad_len;
    while remaining > 0 {
        if remaining <= MAX_FIELD {
            emit_field(&mut out, remaining);
            remaining = 0;
        } else if remaining == MAX_FIELD + 1 {
            // Taking a full MAX_FIELD chunk here would leave exactly 1
            // byte remaining, which can't form its own valid field --
            // take one byte less instead, leaving a safe 2.
            emit_field(&mut out, MAX_FIELD - 1);
            remaining = 2;
        } else {
            emit_field(&mut out, MAX_FIELD);
            remaining -= MAX_FIELD;
        }
    }
    debug_assert_eq!(out.len(), pad_len);
    Some(out)
}

fn identity_key(this: *const c_void) -> usize {
    match crate::hooks::thread_last_socket() {
        Some(s) => {
            crate::hooks::mark_tls_wrapped_socket(s.0 as usize);
            s.0 as usize
        }
        None => this as usize,
    }
}

/// Post-call edit, same shape as every `open`/decrypt-style hook in
/// this project: the real call runs first (nothing to edit exists
/// until it does), then this edits the resulting output bytes in
/// `data`. `size` is the caller's own fixed buffer capacity -- growth
/// beyond it is declined, shrink is padded back to `size` via
/// `protobuf_padding_field` (a real, protobuf-legal filler -- NOT a
/// zero-fill; see that function's own doc comment for why).
unsafe extern "system" fn hooked_serialize_to_array(this: *const c_void, data: *mut u8, size: i32) -> bool {
    let ret = crate::hooks::wait_for_hook(&SERIALIZE_HOOK).call(this, data, size);
    if !ret || data.is_null() || size <= 0 {
        return ret;
    }
    let direction = *SERIALIZE_DIRECTION.get().unwrap_or(&Direction::ServerToClient);
    let original = std::slice::from_raw_parts(data, size as usize).to_vec();
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key(this));
    let Some(edited) = crate::hooks::capture_and_maybe_edit(connection_seq, chunk_seq, direction, Source::Protobuf, original, order_guard)
    else {
        return ret;
    };
    if edited.len() > size as usize {
        crate::hooks::report_diagnostic(format!(
            "protobuf SerializeToArray: edit ({} bytes) exceeds fixed buffer capacity ({size} bytes) -- declining rather than overflowing",
            edited.len()
        ));
        return ret;
    }
    let shrunk = edited.len() != size as usize;
    if shrunk {
        let pad_len = size as usize - edited.len();
        let Some(padding) = protobuf_padding_field(pad_len) else {
            crate::hooks::report_diagnostic(format!(
                "protobuf SerializeToArray: shrink by exactly {pad_len} byte(s) has no valid protobuf padding encoding (minimum field overhead is 2 bytes) -- declining"
            ));
            return ret;
        };
        std::ptr::copy_nonoverlapping(edited.as_ptr(), data, edited.len());
        std::ptr::copy_nonoverlapping(padding.as_ptr(), data.add(edited.len()), padding.len());
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, direction, Source::Protobuf, edited);
    } else {
        std::ptr::copy_nonoverlapping(edited.as_ptr(), data, edited.len());
    }
    ret
}

/// Pre-call edit, same shape as every `seal`/encrypt-style hook in
/// this project: `data`/`size` are captured and possibly edited BEFORE
/// calling through, then the real function is called with OUR OWN
/// buffer and length -- growth and shrink both apply cleanly since
/// nothing downstream depends on the original `size` value.
unsafe extern "system" fn hooked_parse_from_array(this: *mut c_void, data: *const u8, size: i32) -> bool {
    if data.is_null() || size <= 0 {
        return crate::hooks::wait_for_hook(&PARSE_HOOK).call(this, data, size);
    }
    let direction = *PARSE_DIRECTION.get().unwrap_or(&Direction::ClientToServer);
    let original = std::slice::from_raw_parts(data, size as usize).to_vec();
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key(this));
    let Some(edited) = crate::hooks::capture_and_maybe_edit(connection_seq, chunk_seq, direction, Source::Protobuf, original, order_guard)
    else {
        return crate::hooks::wait_for_hook(&PARSE_HOOK).call(this, data, size);
    };
    let changed = edited.len() != size as usize;
    let ret = crate::hooks::wait_for_hook(&PARSE_HOOK).call(this, edited.as_ptr(), edited.len() as i32);
    if changed && ret {
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, direction, Source::Protobuf, edited);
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
        let serialize_addr = base + build.serialize_rva;
        let parse_addr = base + build.parse_rva;
        if !validated(read_fn, lookup_fn, serialize_addr, &build.serialize_prefix) || !validated(read_fn, lookup_fn, parse_addr, &build.parse_prefix) {
            continue;
        }
        let serialize_fn: SerializeToArrayFn = unsafe { std::mem::transmute(serialize_addr as *const c_void) };
        let parse_fn: ParseFromArrayFn = unsafe { std::mem::transmute(parse_addr as *const c_void) };
        let _ = SERIALIZE_DIRECTION.set(build.serialize_direction);
        let _ = PARSE_DIRECTION.set(build.parse_direction);
        install_at(serialize_fn, hooked_serialize_to_array, &SERIALIZE_HOOK, "MessageLite::SerializeToArray", &build.label);
        install_at(parse_fn, hooked_parse_from_array, &PARSE_HOOK, "MessageLite::ParseFromArray", &build.label);
        return;
    }
    crate::hooks::report_diagnostic(
        "protobuf: no known build's SerializeToArray/ParseFromArray RVAs validated against this process -- skipping".to_string(),
    );
}

fn install_at<F>(target: F, detour: F, slot: &OnceLock<GenericDetour<F>>, export_label: &str, build_label: &str)
where
    F: retour::Function + Copy,
{
    match unsafe { GenericDetour::<F>::new(target, detour) } {
        Ok(hook) => {
            if let Err(e) = unsafe { hook.enable() } {
                crate::hooks::report_diagnostic(format!("protobuf: failed to enable hook for {export_label} (build {build_label}): {e}"));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!("protobuf: hook installed and enabled: {export_label} (build {build_label})"));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!("protobuf: failed to create detour for {export_label} (build {build_label}): {e}"))
        }
    }
}

pub fn uninstall() {
    if let Some(hook) = SERIALIZE_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = PARSE_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
}

/// The signature table now lives in `signatures/protobuf.json`: this fails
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
    assert_eq!((b.serialize_rva, b.parse_rva), (0x5af20, 0x59ee0));
    assert_eq!(b.serialize_prefix.len(), 30);
    assert_eq!(&b.serialize_prefix[..4], &[0x57, 0x56, 0x53, 0x48]);
    assert!(KNOWN_BUILDS.iter().all(|b| !b.serialize_prefix.is_empty() && !b.parse_prefix.is_empty()));
    }
}
