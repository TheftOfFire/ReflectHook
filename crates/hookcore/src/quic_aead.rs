//! Hooks Chromium's QUIC (QUICHE) packet protection — the layer real
//! HTTP/3 traffic goes through instead of `SSL_read`/`SSL_write` (see
//! `electron_aead.rs`'s own module doc on the QUIC coverage gap: its
//! TLS-over-TCP hook is blind to QUIC/HTTP-3 by construction, which is
//! why its test harness carries a `disable-quic` switch).
//!
//! **Why this hooks `quic::AeadBaseDecrypter::DecryptPacket`/
//! `quic::AeadBaseEncrypter::EncryptPacket` and not `SSL_read`/
//! `SSL_write`-equivalent**: QUIC's packet protection never goes through
//! BoringSSL's TLS record layer at all — QUICHE (Chromium's own QUIC
//! implementation) derives its own per-packet AEAD keys (HKDF per RFC
//! 9001) and calls straight into BoringSSL's AEAD primitives itself, one
//! packet at a time. `AeadBaseDecrypter`/`AeadBaseEncrypter` are the
//! shared base classes every concrete cipher suite (AES-GCM,
//! ChaCha20-Poly1305) inherits its actual `DecryptPacket`/`EncryptPacket`
//! implementation from — found 2026-11-02 by searching Electron's own
//! published PDB (`tools/pdbdump`) for the mangled symbol names, the
//! same per-app-PDB technique `electron_aead.rs` already uses for
//! `SSL_read`/`SSL_write`. One hook point each covers every real QUIC
//! cipher suite, since none of the
//! concrete subclasses override these methods — confirmed by their
//! absence from the same PDB symbol search. Confirmed live the same day:
//! both hooks fire reliably on real Electron QUIC traffic, decrypting/
//! sealing real application data with no crashes.
//!
//! **Not a plain C function — a C++ virtual member function**, called
//! through a vtable by its real callers, but inline-hooked here exactly
//! like any other function: patching the function's own prologue bytes
//! affects every caller regardless of whether the call arrived via direct
//! call or virtual dispatch, so no vtable patching is needed. The
//! implicit `this` (the `AeadBase{De,En}crypter*` instance) is the real
//! x64 MSVC ABI's first integer argument (`rcx`), confirmed by direct
//! disassembly of both target functions' prologues (not assumed from the
//! mangled signature alone): `EncryptPacket`'s very first instructions
//! after its stack-protector prologue are `mov rsi, rcx` (saving `this`
//! into a callee-saved register) followed by a stack read at an offset
//! that lines up exactly with the 7th integer argument
//! (`max_output_length`) once the preceding 7 register pushes + `sub rsp`
//! are accounted for — real evidence this project's standard "never trust
//! a signature blind" rule applies to QUIC hook points too, not just TLS
//! ones.
//!
//! **Connection identity**: `QuicFramer` (one per logical QUIC
//! connection, owning the whole packet-protection state machine for its
//! lifetime) installs a *separate* `AeadBase{De,En}crypter` object per
//! direction *and* per encryption level (Initial/Handshake/0-RTT/1-RTT) —
//! confirmed by direct disassembly of `QuicFramer::InstallDecrypter`/
//! `SetEncrypter`: both store the installed object's raw pointer into an
//! array on `this` (`QuicFramer*`) indexed by encryption level
//! (`[rcx + level*8 + 0x70]` for decrypters, `+0x98` for encrypters).
//! That means the `this` seen inside `DecryptPacket`/`EncryptPacket`
//! is *not* a stable per-connection key the way `SSL*` already is for
//! `SSL_read`/`SSL_write` — hooking `InstallDecrypter`/`SetEncrypter`
//! too, purely to capture `(installed object pointer -> owning
//! QuicFramer*)` into `DECRYPTER_OWNER`/`ENCRYPTER_OWNER` before the real
//! call zeroes the source `unique_ptr`, is what recovers one stable key
//! (the `QuicFramer*` itself) shared by every encryption level and both
//! directions of one real connection.
//!
//! **Connection-identity cleanup**: `QuicFramer::~QuicFramer()` (a real,
//! virtual destructor with its own address — confirmed by disassembly:
//! its prologue resets `*this`'s vtable pointer to `QuicFramer`'s own,
//! the textbook MSVC destructor pattern) is hooked purely to call
//! `report_connection_closed` the moment a connection's `QuicFramer`
//! actually goes away, the same role `SSL_free` plays for `BoringSsl`
//! (see `electron_aead.rs`). Found live 2026-11-02 that without this, a
//! `QuicFramer*` address freed and reused by a later, unrelated
//! connection would silently inherit the dead connection's
//! `connection_seq` (and, via stale `DECRYPTER_OWNER`/`ENCRYPTER_OWNER`
//! entries, misattribute a reused decrypter/encrypter pointer too) —
//! visible in the engine as a brand-new stream's offset-0 fragment
//! getting rejected as "not a clean boundary" because the registry still
//! thought that stream already had data on it from the *previous*
//! connection that happened to reuse the same address.
//!
//! **Editing**: wired into the same `capture_and_maybe_edit` pipeline
//! every other hook uses, with `Source::Quic` — shown/edited as raw bytes
//! only (same as any non-HTTP/2 `Raw` traffic), since what's captured
//! here is QUIC frame encoding (STREAM frames wrapping QPACK-compressed
//! HTTP/3 headers), not plain HTTP bytes — a protocol-aware editor
//! (`engine::http3`, analogous to `engine::http2`) doesn't exist yet. A
//! length-changing raw edit risks desyncing QUIC's own framing (frame
//! length fields, STREAM offsets) the same way an unaware raw edit of
//! HTTP/2 bytes would before `http2.rs` existed — no new risk category,
//! just extended to a new protocol. `DecryptPacket`'s output is bounded
//! by the real caller's buffer (`max_output_length`), same truncation
//! risk as `SSL_read`; `EncryptPacket` has no partial-success concept
//! (it either fully encrypts the given plaintext or fails outright), so
//! unlike `SSL_write` there's nothing to "truncate" on the encrypt side —
//! either the whole edit went out, or `EncryptPacket` returned `false`
//! and nothing did.

use crate::hooks::capture_and_maybe_edit;
use crate::staticssl::{safe_read, ReadProcessMemoryFn, RtlLookupFunctionEntryFn};
use retour::GenericDetour;
use shared::{Direction, Source};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};
use windows::core::PCSTR;
use windows::Win32::System::LibraryLoader::GetModuleHandleA;

/// Layout of `std::string_view`/`absl::string_view` under the MSVC STL:
/// `{ const char* data; size_t size; }`. A 16-byte aggregate like this is
/// never passed in registers under the x64 MSVC ABI (only 1/2/4/8-byte
/// aggregates qualify) — always passed by reference to a caller-owned
/// temporary, which is why every hooked function below takes
/// `*const StringView` for these parameters rather than the struct by
/// value.
#[repr(C)]
struct StringView {
    data: *const u8,
    len: usize,
}

/// `bool AeadBaseDecrypter::DecryptPacket(uint64_t packet_number,
/// string_view associated_data, string_view ciphertext, char* output,
/// size_t* output_length, size_t max_output_length)` — `this` is the
/// implicit first argument (`rcx`), confirmed by direct disassembly (see
/// module doc). Decrypts in place into `output`; `*output_length` is the
/// real plaintext length on success.
type DecryptPacketFn = unsafe extern "system" fn(
    this: *mut c_void,
    packet_number: u64,
    associated_data: *const StringView,
    ciphertext: *const StringView,
    output: *mut u8,
    output_length: *mut usize,
    max_output_length: usize,
) -> bool;

/// `bool AeadBaseEncrypter::EncryptPacket(uint64_t packet_number,
/// string_view associated_data, string_view plaintext, char* output,
/// size_t* output_length, size_t max_output_length)` — same shape as
/// `DecryptPacketFn`. `plaintext` is the real cleartext QUIC packet
/// payload about to be sealed — unlike `DecryptPacket`, an edit here has
/// to happen *before* the real call, same reasoning as `SSL_write`.
type EncryptPacketFn = unsafe extern "system" fn(
    this: *mut c_void,
    packet_number: u64,
    associated_data: *const StringView,
    plaintext: *const StringView,
    output: *mut u8,
    output_length: *mut usize,
    max_output_length: usize,
) -> bool;

/// `void QuicFramer::InstallDecrypter(EncryptionLevel level,
/// unique_ptr<QuicDecrypter> decrypter)` — `unique_ptr<T>` with the
/// default deleter has the same layout as a bare `T*` under the MSVC
/// STL (no vtable, no extra state), but is still passed *by reference*
/// to a caller-owned temporary under the x64 MSVC ABI (non-trivial
/// destructor disqualifies it from the "small aggregate in a register"
/// rule) — confirmed by direct disassembly: the real function's first
/// real instruction after its prologue is `mov r8, [r8]`, dereferencing
/// this exact parameter to pull out the raw pointer. `level`'s real type
/// is `EncryptionLevel` (a small enum); declared `u32` here to occupy a
/// full argument-register slot the normal way, even though the real
/// function only ever reads its low byte.
type InstallDecrypterFn =
    unsafe extern "system" fn(this: *mut c_void, level: u32, decrypter_uptr: *mut *mut c_void);

/// `void QuicFramer::SetEncrypter(EncryptionLevel level,
/// unique_ptr<QuicEncrypter> encrypter)` — same shape and same
/// by-reference `unique_ptr` passing as `InstallDecrypterFn`, confirmed
/// by the same disassembly pattern (`mov r8, [r8]`) against a sibling
/// array field on `this` (`+0x98` instead of `+0x70`).
type SetEncrypterFn = unsafe extern "system" fn(this: *mut c_void, level: u32, encrypter_uptr: *mut *mut c_void);

/// `virtual QuicFramer::~QuicFramer()` — confirmed real via disassembly
/// (see module doc). Only ever called with `this` (`rcx`); C++
/// destructors return nothing.
type QuicFramerDtorFn = unsafe extern "system" fn(this: *mut c_void);

#[derive(serde::Deserialize)]
struct KnownBuild {
    label: String,
    #[serde(with = "crate::signatures::hex_usize")]
    decrypt_packet_rva: usize,
    #[serde(with = "crate::signatures::hex_usize")]
    encrypt_packet_rva: usize,
    #[serde(with = "crate::signatures::hex_usize")]
    install_decrypter_rva: usize,
    #[serde(with = "crate::signatures::hex_usize")]
    set_encrypter_rva: usize,
    #[serde(with = "crate::signatures::hex_usize")]
    quic_framer_dtor_rva: usize,
}

/// All four RVAs per build derived 2026-11-02 via `tools/pdbdump` against
/// Electron's own published PDB (its GitHub release asset). The
/// `electron.exe-44.9.3` entry's bytes have been directly confirmed via
/// disassembly (see module doc).
static KNOWN_BUILDS: std::sync::LazyLock<Vec<KnownBuild>> = std::sync::LazyLock::new(|| {
    crate::signatures::load("quic_aead", include_str!("../../../signatures/quic_aead.json"))
});

static DECRYPT_HOOK: OnceLock<GenericDetour<DecryptPacketFn>> = OnceLock::new();
static ENCRYPT_HOOK: OnceLock<GenericDetour<EncryptPacketFn>> = OnceLock::new();
static INSTALL_DECRYPTER_HOOK: OnceLock<GenericDetour<InstallDecrypterFn>> = OnceLock::new();
static SET_ENCRYPTER_HOOK: OnceLock<GenericDetour<SetEncrypterFn>> = OnceLock::new();
static QUIC_FRAMER_DTOR_HOOK: OnceLock<GenericDetour<QuicFramerDtorFn>> = OnceLock::new();

/// `AeadBaseDecrypter*`/`AeadBaseEncrypter*` -> owning `QuicFramer*`
/// (used as the stable per-connection key, see module doc). Separate
/// maps since the two pointer spaces are unrelated and could coincide.
fn decrypter_owner() -> &'static Mutex<HashMap<usize, usize>> {
    static MAP: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}
fn encrypter_owner() -> &'static Mutex<HashMap<usize, usize>> {
    static MAP: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Looks up `ptr`'s owning `QuicFramer*` if `InstallDecrypter`/
/// `SetEncrypter` ever recorded one, falling back to `ptr` itself
/// otherwise — graceful degradation for a decrypter/encrypter installed
/// through a path this module doesn't hook (e.g. `SetDecrypter`/
/// `SetAlternativeDecrypter`, deliberately not hooked — see module doc),
/// rather than losing the chunk entirely. Also caps each map at 500
/// entries the same way `engine::http2::Registry` caps its own
/// connection table, for the same long-running-process reason.
fn owner_or_self(map: &Mutex<HashMap<usize, usize>>, ptr: usize) -> usize {
    let mut map = map.lock().unwrap();
    if map.len() >= 500 && !map.contains_key(&ptr) {
        map.clear();
    }
    map.get(&ptr).copied().unwrap_or(ptr)
}

unsafe extern "system" fn hooked_install_decrypter(this: *mut c_void, level: u32, decrypter_uptr: *mut *mut c_void) {
    // Must read before calling the real function: it moves out of
    // `decrypter_uptr` (zeroes the source), confirmed by disassembly
    // (`mov qword [rsi], 0` right after the `mov r8, [r8]` dereference).
    if !decrypter_uptr.is_null() {
        let raw = *decrypter_uptr;
        if !raw.is_null() {
            decrypter_owner().lock().unwrap().insert(raw as usize, this as usize);
        }
    }
    crate::hooks::wait_for_hook(&INSTALL_DECRYPTER_HOOK).call(this, level, decrypter_uptr)
}

unsafe extern "system" fn hooked_set_encrypter(this: *mut c_void, level: u32, encrypter_uptr: *mut *mut c_void) {
    if !encrypter_uptr.is_null() {
        let raw = *encrypter_uptr;
        if !raw.is_null() {
            encrypter_owner().lock().unwrap().insert(raw as usize, this as usize);
        }
    }
    crate::hooks::wait_for_hook(&SET_ENCRYPTER_HOOK).call(this, level, encrypter_uptr)
}

/// Fires the moment a connection's `QuicFramer` is actually destroyed —
/// see module doc for why this matters (stale connection-identity
/// reuse). Cleanup happens *before* calling the real destructor, same
/// ordering `electron_aead.rs`'s `hooked_ssl_free` uses: nothing about
/// our own bookkeeping depends on the real teardown having happened yet,
/// and doing it first means a panic in cleanup (there shouldn't be one,
/// but) can never leave the real destructor un-run.
unsafe extern "system" fn hooked_quic_framer_dtor(this: *mut c_void) {
    let addr = this as usize;
    crate::hooks::report_connection_closed(addr);
    // Also scrub any decrypter/encrypter-owner entries still pointing at
    // this now-dead `QuicFramer*` — belt-and-suspenders against the
    // *other* half of the staleness risk: a decrypter/encrypter pointer
    // getting reused later and transiently resolving to a connection
    // identity `connections()` itself has already forgotten (harmless on
    // its own, since `connections().next` would just treat that as a
    // fresh owner — but there's no reason to let the map hold a
    // known-dead mapping any longer than it has to).
    decrypter_owner().lock().unwrap().retain(|_, owner| *owner != addr);
    encrypter_owner().lock().unwrap().retain(|_, owner| *owner != addr);
    crate::hooks::wait_for_hook(&QUIC_FRAMER_DTOR_HOOK).call(this)
}

/// Decrypt direction (ciphertext -> plaintext, server to client). The
/// real call always runs first — same reasoning as `electron_aead.rs`'s
/// `hooked_ssl_read`: decryption happens in place, so there's no sensible
/// way to "edit before decrypting."
unsafe extern "system" fn hooked_decrypt_packet(
    this: *mut c_void,
    packet_number: u64,
    associated_data: *const StringView,
    ciphertext: *const StringView,
    output: *mut u8,
    output_length: *mut usize,
    max_output_length: usize,
) -> bool {
    let ok = crate::hooks::wait_for_hook(&DECRYPT_HOOK).call(
        this, packet_number, associated_data, ciphertext, output, output_length, max_output_length,
    );
    if !ok || output.is_null() || output_length.is_null() {
        return ok;
    }
    let original_len = *output_length;
    if original_len == 0 {
        return ok;
    }
    let original = std::slice::from_raw_parts(output, original_len).to_vec();
    let owner = owner_or_self(decrypter_owner(), this as usize);
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(owner);
    if let Some(edited) = capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::Quic, original, order_guard) {
        // Same bounded-buffer truncation risk `hooked_ssl_read` documents:
        // `output`/`max_output_length` are the caller's own real buffer
        // and its true capacity.
        let written = edited.len().min(max_output_length);
        std::ptr::copy_nonoverlapping(edited.as_ptr(), output, written);
        *output_length = written;
        if edited.len() > original_len {
            crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ServerToClient, Source::Quic, edited[..written].to_vec());
        }
    }
    ok
}

/// Encrypt direction (plaintext -> ciphertext, client to server). Unlike
/// decrypt, an edit has to happen *before* the real call, same reasoning
/// as `hooked_ssl_write` — a new `StringView` pointing at the edited
/// bytes is built and passed in place of the caller's own `plaintext`
/// parameter.
unsafe extern "system" fn hooked_encrypt_packet(
    this: *mut c_void,
    packet_number: u64,
    associated_data: *const StringView,
    plaintext: *const StringView,
    output: *mut u8,
    output_length: *mut usize,
    max_output_length: usize,
) -> bool {
    if !plaintext.is_null() {
        let pt = &*plaintext;
        if !pt.data.is_null() && pt.len > 0 {
            let original = std::slice::from_raw_parts(pt.data, pt.len).to_vec();
            let owner = owner_or_self(encrypter_owner(), this as usize);
            let (connection_seq, chunk_seq, order_guard) = crate::connections().next(owner);
            if let Some(edited) =
                capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::Quic, original, order_guard)
            {
                let grew = edited.len() > pt.len;
                let edited_view = StringView { data: edited.as_ptr(), len: edited.len() };
                let ok = crate::hooks::wait_for_hook(&ENCRYPT_HOOK).call(
                    this, packet_number, associated_data, &edited_view, output, output_length, max_output_length,
                );
                // No partial-success concept here, unlike `SSL_write`:
                // `EncryptPacket` either fully encrypts the plaintext it
                // was given or returns `false` and sends nothing — so a
                // growing edit either fully applied (report it) or didn't
                // happen at all (nothing to report).
                if grew && ok {
                    crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ClientToServer, Source::Quic, edited);
                }
                return ok;
            }
        }
    }
    crate::hooks::wait_for_hook(&ENCRYPT_HOOK).call(this, packet_number, associated_data, plaintext, output, output_length, max_output_length)
}

pub fn install() {
    // Same reasoning as `electron_aead.rs`: the main module of *this*
    // process (Electron uses one binary for every process role).
    let main_base = unsafe {
        match GetModuleHandleA(PCSTR::null()) {
            Ok(h) if !h.is_invalid() => Some(h.0 as usize),
            _ => None,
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

    const DECRYPT_PREFIX: &[u8] = &[
        0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53, 0x48, 0x81, 0xec, 0x90, 0x01, 0x00, 0x00,
        0x48, 0x8b, 0x05, 0xe7, 0x14, 0x4b, 0x03, 0x48, 0x31, 0xe0,
    ];
    const ENCRYPT_PREFIX: &[u8] = &[
        0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x53, 0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00,
        0x48, 0x89, 0xce, 0x48, 0x8b, 0x84, 0x24, 0xf0, 0x00, 0x00, 0x00,
    ];
    // `InstallDecrypter`/`SetEncrypter` prologues up to (and including)
    // the `mov r8, [r8]` unique_ptr dereference this module's whole
    // connection-identity correlation depends on -- cut off there
    // deliberately, the two functions' bytes diverge immediately after
    // (different jump-target offsets, different array base offset).
    const INSTALL_DECRYPTER_PREFIX: &[u8] =
        &[0x56, 0x48, 0x83, 0xec, 0x20, 0x80, 0xfa, 0x05, 0x73, 0x5f, 0x4c, 0x89, 0xc6, 0x0f, 0xb6, 0xc2, 0x4d, 0x8b, 0x00];
    const SET_ENCRYPTER_PREFIX: &[u8] =
        &[0x56, 0x48, 0x83, 0xec, 0x20, 0x80, 0xfa, 0x05, 0x73, 0x65, 0x4c, 0x89, 0xc6, 0x0f, 0xb6, 0xc2, 0x4d, 0x8b, 0x00];
    // `~QuicFramer()`'s full confirmed prologue, up through the classic
    // "reset *this's vtable pointer to this class's own" MSVC destructor
    // pattern (`mov [rcx], rax` after a RIP-relative vtable load) that's
    // what confirms this is genuinely a destructor and not some other
    // function that happens to share the earlier push/sub bytes.
    const QUIC_FRAMER_DTOR_PREFIX: &[u8] = &[
        0x56, 0x48, 0x83, 0xec, 0x20, 0x48, 0x89, 0xce, 0x48, 0x8d, 0x05, 0xd1, 0x6b, 0x5e, 0x01, 0x48, 0x89, 0x01, 0x48, 0x8b,
        0x89, 0x20, 0x01, 0x00, 0x00, 0x48, 0xc7, 0x86, 0x20, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0x85, 0xc9,
    ];

    for build in KNOWN_BUILDS.iter() {
        for base in [main_base].into_iter().flatten() {
            let decrypt_addr = base + build.decrypt_packet_rva;
            let encrypt_addr = base + build.encrypt_packet_rva;
            // Both RVAs must validate for this exact build/base pair —
            // these prefixes were only ever confirmed as a matched pair
            // from one real build's bytes on disk (`tools/pdbdump`), not
            // independently, so only installing one half on a partial
            // match risks silently hooking the wrong build's function if
            // RVAs ever collide by coincidence.
            if !validated(read_fn, lookup_fn, decrypt_addr, DECRYPT_PREFIX)
                || !validated(read_fn, lookup_fn, encrypt_addr, ENCRYPT_PREFIX)
            {
                continue;
            }
            let decrypt_fn: DecryptPacketFn = unsafe { std::mem::transmute(decrypt_addr as *const c_void) };
            let encrypt_fn: EncryptPacketFn = unsafe { std::mem::transmute(encrypt_addr as *const c_void) };
            install_at(decrypt_fn, hooked_decrypt_packet, &DECRYPT_HOOK, "AeadBaseDecrypter::DecryptPacket", &build.label);
            install_at(encrypt_fn, hooked_encrypt_packet, &ENCRYPT_HOOK, "AeadBaseEncrypter::EncryptPacket", &build.label);

            // Best-effort: the connection-identity correlation these
            // enable is a quality-of-life/correctness improvement for
            // display grouping, not a prerequisite for capture/edit to
            // work at all (`owner_or_self` falls back to the raw
            // decrypter/encrypter pointer) — so a validation failure here
            // doesn't block installing the two hooks above.
            let install_decrypter_addr = base + build.install_decrypter_rva;
            let set_encrypter_addr = base + build.set_encrypter_rva;
            if validated(read_fn, lookup_fn, install_decrypter_addr, INSTALL_DECRYPTER_PREFIX) {
                let f: InstallDecrypterFn = unsafe { std::mem::transmute(install_decrypter_addr as *const c_void) };
                install_at(f, hooked_install_decrypter, &INSTALL_DECRYPTER_HOOK, "QuicFramer::InstallDecrypter", &build.label);
            } else {
                crate::hooks::report_diagnostic(format!(
                    "quic_aead: QuicFramer::InstallDecrypter candidate for build '{}' did not validate -- \
                     decrypt-side connection grouping will fall back to the raw decrypter pointer",
                    &build.label
                ));
            }
            if validated(read_fn, lookup_fn, set_encrypter_addr, SET_ENCRYPTER_PREFIX) {
                let f: SetEncrypterFn = unsafe { std::mem::transmute(set_encrypter_addr as *const c_void) };
                install_at(f, hooked_set_encrypter, &SET_ENCRYPTER_HOOK, "QuicFramer::SetEncrypter", &build.label);
            } else {
                crate::hooks::report_diagnostic(format!(
                    "quic_aead: QuicFramer::SetEncrypter candidate for build '{}' did not validate -- \
                     encrypt-side connection grouping will fall back to the raw encrypter pointer",
                    &build.label
                ));
            }
            // Also best-effort, same reasoning: without this, a
            // connection identity just never gets cleaned up (falls back
            // to the pre-2026-11-02 behavior) rather than anything
            // breaking outright.
            let quic_framer_dtor_addr = base + build.quic_framer_dtor_rva;
            if validated(read_fn, lookup_fn, quic_framer_dtor_addr, QUIC_FRAMER_DTOR_PREFIX) {
                let f: QuicFramerDtorFn = unsafe { std::mem::transmute(quic_framer_dtor_addr as *const c_void) };
                install_at(f, hooked_quic_framer_dtor, &QUIC_FRAMER_DTOR_HOOK, "QuicFramer::~QuicFramer", &build.label);
            } else {
                crate::hooks::report_diagnostic(format!(
                    "quic_aead: QuicFramer::~QuicFramer candidate for build '{}' did not validate -- \
                     connection identities won't be cleaned up on connection close for this build",
                    &build.label
                ));
            }
            return;
        }
    }
}

/// Same double-check `electron_aead.rs` uses: a real
/// function genuinely begins at `addr` (`RtlLookupFunctionEntry`) *and*
/// its bytes match a known build's real prologue, read directly from that
/// build's own binary on disk (`tools/pdbdump`) ahead of time, not
/// assumed or live-disassembled.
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
                    "quic_aead: failed to enable hook for {export_label} (build {build_label}): {e}"
                ));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!(
                "quic_aead: hook installed and enabled: {export_label} (build {build_label})"
            ));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!(
                "quic_aead: failed to create detour for {export_label} (build {build_label}): {e}"
            ));
        }
    }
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
    if let Some(hook) = INSTALL_DECRYPTER_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = SET_ENCRYPTER_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = QUIC_FRAMER_DTOR_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
}

/// The signature table now lives in `signatures/quic_aead.json`: this fails
/// the build if that file stops parsing (the loader would otherwise
/// quietly yield an empty table) or loses a known entry.
#[cfg(test)]
mod signature_data_tests {
    #[allow(unused_imports)]
    use super::*;

    #[test]
    fn known_signatures_load_from_json() {
    // at least: the signature pipeline appends new entries, so never pin the exact count
    assert!(KNOWN_BUILDS.len() >= 1);
    let b = &KNOWN_BUILDS[0];
    assert_eq!(b.label, "electron.exe-44.9.3");
    assert_eq!((b.decrypt_packet_rva, b.encrypt_packet_rva), (0xaec3b40, 0xa9ff250));
    assert_eq!(b.quic_framer_dtor_rva, 0xa30b250);
    }
}
