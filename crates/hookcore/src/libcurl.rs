//! Hooks libcurl's own internal LibreSSL record-layer functions
//! (`ssl3_read_bytes`/`ssl3_write_bytes`) directly inside `curl.exe`
//! itself -- the official win64-mingw curl release statically links
//! LibreSSL straight into the main executable, with no separate
//! `libssl*.dll` loaded at runtime at all (confirmed live: a Frida
//! backtrace on every `send`/`recv` call showed only `curl.exe` frames,
//! never the sibling `libcurl-x64.dll` the same release also ships --
//! that DLL is a separate redistributable for OTHER programs to link
//! against, never loaded by `curl.exe` itself). `openssl.rs`'s own
//! dynamic-DLL-name scanning and the Node-style main-module *export*
//! fallback (`staticssl.rs`) both come up empty here: `objdump -p`
//! confirms `libcurl-x64.dll` exports nothing SSL-shaped, and `curl.exe`
//! has no export table at all (a plain EXE, not unusual). Needed a
//! genuine fresh RE pass, not a quick verification -- see
//! `libcurl_signature_fetch_howto.md` for the full discovery writeup.
//!
//! **Pinned to this exact build**: curl 8.23.0 (Build 8.23.0_10),
//! LibreSSL 4.4.1, from curl.se's own official win64-mingw release
//! (`curl-8.23.0_10-win64-mingw.zip`). Same "signature tied to one
//! exact build, not a version range" caveat `staticssl.rs`'s own module
//! doc already states for Node -- re-derive via the same method
//! (Frida-first discovery, see below) before trusting this against a
//! different curl/LibreSSL build.
//!
//! **Discovery method, in order (static analysis alone went nowhere on
//! this stripped, GCC-optimized release build -- no Function ID
//! matches, no debug strings, no retained symbol names beyond `objdump
//! -t`'s bare 7 linker-internal entries)**:
//! 1. Spawn-mode Frida (`start_frida_session`, paused at entry) on a
//!    real `curl.exe` request, hooking the raw `send`/`recv` Winsock
//!    exports and walking `Thread.backtrace(ACCURATE)` -- came back
//!    empty here (this build's stripped unwind info defeats accurate
//!    stack walking the same way it defeats this project's own
//!    `RtlLookupFunctionEntry` validation, below), so `FUZZY` mode plus
//!    manual `objdump -d` cross-referencing around the candidate
//!    addresses was the real path in.
//! 2. **A hard lesson worth keeping**: `Thread.backtrace()` returns
//!    RETURN addresses (just past a `call`), not function entries --
//!    `Interceptor.attach`-ing one directly and reading `args[]` reads
//!    whatever that SURROUNDING code happens to have in those
//!    registers at that arbitrary mid-function instruction, not a
//!    fresh call's real arguments. Produced a run of confusing,
//!    internally-inconsistent register dumps (duplicated values,
//!    pointer-shaped "lengths") before this was caught -- the fix is
//!    always resolving the real function's own entry address (via
//!    `objdump -d` scanning backward for the enclosing prologue) and
//!    hooking THAT instead.
//! 3. Once real candidate entries were found, the fastest ground-truth
//!    check beat guessing from static context every time: hook the
//!    candidate's real entry, dump every argument slot as both a raw
//!    int and an attempted string/byte read, and look for recognizable
//!    plaintext. This is what actually distinguished `ssl3_write_bytes`
//!    (at first mistaken for a *different*, smaller function --
//!    `ssl3_send_alert` -- that happens to share its own tail code,
//!    `0x28a7ab`, with the real one) from the real thing: the real
//!    entry's `r8` argument, on the right call, read back as the exact
//!    literal `"GET / HTTP/1.1\r\nHost: example.com\r\n..."` this
//!    project's own test request sent. Confirmed mirror-image for
//!    `ssl3_read_bytes`: its own `r8` argument, after the real call
//!    returns, held `"<!doctype html>..."` -- the real decrypted
//!    response body. Neither was trusted as "probably right" from
//!    static shape alone; both were confirmed with real, live plaintext
//!    before anything was wired into a hook.
//! 4. A third, structurally-similar-looking function
//!    (`0x1402c1200`/`0x1402c1380`, called by both) turned out to be a
//!    LOWER layer entirely -- a raw "drain pending ciphertext to the
//!    socket" / "fill buffer with raw ciphertext from the socket"
//!    primitive, operating on bytes already encrypted (write) or not
//!    yet decrypted (read). Confirmed via the same technique: its own
//!    arguments never showed real plaintext, and tracing its own
//!    caller (`this.context.rsp.readPointer()` at entry -- a more
//!    reliable immediate-caller read than fuzzy backtracing once a
//!    function's real entry is already known) always landed back
//!    inside `ssl3_write_bytes`'s own body. Confirms the plaintext
//!    boundary is genuinely `ssl3_{read,write}_bytes`, not this lower
//!    layer -- hooking the lower layer would only ever see ciphertext.
//!
//! **No `.pdata`/RUNTIME_FUNCTION validation available for this
//! target** -- confirmed empirically, not assumed: this build's
//! `.pdata` section holds only 128 entries total for a `.text` section
//! Ghidra's own inventory counts ~1900 functions in, a known MinGW/GCC
//! gap in SEH unwind-info emission for plain C code with no C++
//! exceptions (unlike the MSVC-built Node.js targets `staticssl.rs`'s
//! own signatures validate this way). Neither target function has an
//! entry. Used `go_tls::find_unvalidated` (the same scan
//! `gosave_systemstack_switch` already needed, for the identical
//! reason) instead, and separately confirmed both patterns are unique
//! across the entire `.text` section (exactly one match each, at the
//! expected address) as the best available substitute safety check.
//!
//! **ABI: plain Windows x64, no naked-asm systemstack-switch machinery
//! needed at all** (unlike Go/quic-go's `ABIInternal`) -- both
//! functions take all four arguments in `rcx`/`rdx`/`r8`/`r9` exactly
//! per the ordinary calling convention Rust's own `extern "system"`
//! already generates correctly:
//! - `ssl3_write_bytes(ssl: *mut c_void, content_type: usize, buf: *const u8, len: usize) -> isize`
//!   -- `content_type` (e.g. `0x14`=ChangeCipherSpec, `0x17`=
//!   ApplicationData, confirmed live via a real CCS message, a single
//!   `0x01` byte) is never interpreted by this hook, only passed
//!   through unchanged; `len` is a genuine 64-bit `size_t` (confirmed:
//!   its bounds check against `0x4000` uses a `REX.W`-prefixed 64-bit
//!   compare, not a 32-bit one).
//! - `ssl3_read_bytes(ssl: *mut c_void, aux: usize, buf: *mut u8, len: usize) -> isize`
//!   -- `aux` is some second, internal-use pointer-or-flags argument
//!   this hook never needed to interpret either (confirmed: not a
//!   `const void*`-style literal buffer); `len` is the caller's real
//!   buffer capacity, same "safe growth ceiling" role `openssl.rs`'s
//!   own `num` argument plays for `SSL_read`.
//!
//! **Growth is safe on both directions, unlike every QUIC anchor in
//! this project**: this is a plain TCP-carried TLS connection, not
//! QUIC -- nothing here pre-commits an outer packet length before the
//! record layer runs, so there's no equivalent of quic_go.rs's/
//! rustls_quic.rs's "zero-pad a shrink, decline growth outright"
//! workaround needed. Same `openssl.rs`-style "loop the real call
//! until every edited byte is sent, bound a growing read by the
//! caller's own requested `len`" policy applies directly. Live-verified
//! end to end against a real injected `curl.exe`, including an actual
//! growing write-side edit (not just passthrough capture) surviving a
//! full upload and a valid, uncorrupted response coming back -- the
//! growth loop's correctness was confirmed via curl's own byte
//! accounting (`upload completely sent off: N bytes`, matching the
//! ORIGINAL unedited total) plus the server's echoed response decoding
//! cleanly, not just by the absence of a crash.
//!
//! **No exported `SSL_get_fd` to resolve the real socket with, unlike
//! `openssl.rs`**: curl.exe's static, export-less build rules out that
//! module's `resolve_and_alias_socket` approach outright. A first
//! attempt at a fixed struct-offset guess (`ssl+0xb8` -> pointer ->
//! `+0x48`, found via a live Frida memory scan for the known real
//! socket value) looked like a clean, unique hit on one run but failed
//! outright on a second, fresh run (a coincidental heap-garbage match,
//! caught by this project's own second-run verification habit before
//! it was trusted) -- curl's own custom BIO wraps its internal
//! `Curl_cfilter` connection object, not OpenSSL's plain `BIO_s_socket`,
//! so there's no simple fixed field to read. Resolved instead via
//! `hooks::thread_last_socket()` -- the same mechanism `rustls.rs`
//! already uses for this identical problem -- since curl's BIO calls
//! `send`/`recv` synchronously, nested inside this very call. See
//! `resolve_and_alias_socket` below.

use crate::hooks::capture_and_maybe_edit;
use crate::signature::Pattern;
use retour::RawDetour;
use shared::{Direction, Source};
use std::ffi::c_void;
use std::sync::OnceLock;

static WRITE_DETOUR: OnceLock<RawDetour> = OnceLock::new();
static READ_DETOUR: OnceLock<RawDetour> = OnceLock::new();
static GCM_READ_DETOUR: OnceLock<RawDetour> = OnceLock::new();

type Ssl3WriteBytesFn = unsafe extern "system" fn(*mut c_void, usize, *const u8, usize) -> isize;
type Ssl3ReadBytesFn = unsafe extern "system" fn(*mut c_void, usize, *mut u8, usize) -> isize;
type GcmCipherUpdateFn = unsafe extern "system" fn(*mut c_void, *const u8, *mut u8, usize, usize) -> i32;

static mut WRITE_TRAMPOLINE_ADDR: usize = 0;
static mut READ_TRAMPOLINE_ADDR: usize = 0;
static mut GCM_READ_TRAMPOLINE_ADDR: usize = 0;

// Which `ssl` pointers have already had `resolve_and_alias_socket` run for
// them -- same first-call-wins gate `openssl.rs`'s own `RESOLVED_SSL_PTRS`
// uses, for the same reason (cheap to call from every hook body).
static RESOLVED_SSL_PTRS: OnceLock<std::sync::Mutex<std::collections::HashSet<usize>>> = OnceLock::new();

/// `openssl.rs`'s `resolve_and_alias_socket` gets the real fd by calling
/// the target's own exported `SSL_get_fd` -- not available here, since
/// curl.exe statically links LibreSSL with no export table at all (see
/// this file's own module doc). Uses `hooks::thread_last_socket()`
/// instead: curl's own custom BIO calls `send`/`recv` synchronously,
/// nested inside this very `ssl3_write_bytes`/`ssl3_read_bytes` call, so
/// `winsock.rs`'s hooks will have already recorded this thread's real
/// socket by the time a LATER call here runs (first-ever call on a fresh
/// thread is the one gap: nothing's been recorded yet, so it just falls
/// through unaliased and uncorrelated that one time -- the exact same
/// bootstrap gap `rustls.rs` already accepts for the identical reason).
/// Once resolved: marks the socket TLS-wrapped (`winsock.rs` stops
/// reporting its own now-redundant ciphertext view of this connection)
/// and aliases this `ssl`'s identity onto it.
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

/// curl 8.23.0_10 (LibreSSL 4.4.1, win64-mingw) -- see this file's own
/// module doc for the full discovery method and why this is pinned to
/// one exact build rather than a version range.
const SSL3_WRITE_BYTES_SIGNATURE: &str = "55 41 57 41 56 41 54 56 57 53 48 81 EC D0 00 00 00 48 8D AC 24 80 00 00 00 83 79 24 00 74 14 31 C0 48 81 C4 D0 00 00 00 5B 5F 5E 41 5C 41 5E 41 5F 5D C3 80 FA 17 75 13 48 8B 41 40 48 85 C0 74 0A 48 C7 41 40 00 00 00 00 EB D6 48 8B 41 30 48 85 C0 74 7A 4C 89 C6 89 D3 4C 89 CF 48 8B 91 C8 00 00 00 49 89 CE 4C 8B 81 20 01 00 00 48 89 C1 E8 ?? ?? ?? ?? 48 85 C0 7E A7 49 8B 4E 30 E8 ?? ?? ?? ?? 4C 89 F1 49 C7 46 30 00 00 00 00 45 0F B6 46 38 41 38 D8 75 15 48 8B 41 48 48 C7 41 48 00 00 00 00 C6 41 38 00 E9 74 FF FF FF 48 C7 C0 FF FF FF FF 41 80 F8 17 0F 85 63 FF FF FF 89 DA 48 8B 41 48 48 89 41 40 49 89 F9 49 89 F0 48 C7 C0 FF FF FF FF 49 81 F9 00 40 00 00 0F 87 3F FF FF FF 83 79 10 00 74 0E 48 83 B9 A8 00 00 00 00 0F 84 2B FF FF FF 4C 89 C7 41 89 D7 4C 89 CE 48 89 CB 31 C9 E8 ?? ?? ?? ?? 48 C7 43 30 00 00 00 00 E8 ?? ?? ?? ?? 48 89 43 30 48 85 C0 0F 84 BB 02 00 00 49 89 D8 48 8B 93 A8 00 00 00 44 89 F9 41 80 FF 14 0F 84 B0 02 00 00 48 85 D2 0F 84 A7 02 00 00 48 C7 45 D0 00 00 00 00 48 C7 45 48 00 00 00 00 48 C7 45 40 00 00 00 00 48 C7 45 08 00 00 00 00 48 C7 45 10 00 00 00 00 48 C7 45 18 00 00 00 00 48 C7 45 F8 00 00 00 00";
const SSL3_READ_BYTES_SIGNATURE: &str = "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC 08 01 00 00 48 8D AC 24 80 00 00 00 4C 89 CF 4C 89 C3 41 89 D6 48 89 CE E8 ?? ?? ?? ?? 48 83 F8 01 75 08 83 7E 20 00 74 16 31 C0 48 81 C4 08 01 00 00 5B 5F 5E 41 5C 41 5D 41 5E 41 5F 5D C3 48 8B 8E 98 00 00 00 E8 ?? ?? ?? ?? 48 85 C0 74 50 83 7E 18 00 74 14 48 8B 8E 98 00 00 00 E8 ?? ?? ?? ?? 3C 16 0F 85 4D 01 00 00 48 8B 8E 98 00 00 00 E8 ?? ?? ?? ?? 44 38 F0 0F 85 15 01 00 00 83 BD F0 00 00 00 00 48 8B 8E 98 00 00 00 48 89 DA 49 89 F8 0F 84 3E 01 00 00 E8 ?? ?? ?? ?? EB 8B 48 8B 4E 28 48 85 C9 75 15 E8 ?? ?? ?? ?? 48 89 C1 48 89 46 28 48 85 C0 0F 84 55 03 00 00 48 8B 96 C0 00 00 00 4C 8B 86 20 01 00 00 E8 ?? ?? ?? ?? 48 85 C0 0F 8E EC 00 00 00 C6 85 86 00 00 00 00 0F 57 C0 0F 29 45 D0 48 C7 45 E0 00 00 00 00 48 8B 4E 28 E8 ?? ?? ?? ?? 41 89 C7 66 81 3E 03 03 75 17 48 8B 4E 28 E8 ?? ?? ?? ?? 0F B7 C0 3D 03 03 00 00 0F 85 C7 00 00 00 41 80 FF 14 0F 85 C9 00 00 00 83 7E 04 00 0F 84 DA 00 00 00 83 7E 08 02 0F 8D D0 00 00 00 48 8B 4E 28 48 8D 55 D0 E8 ?? ?? ?? ?? 85 C0 74 33 48 8D 4D D0 48 8D 95 86 00 00 00 E8 ?? ?? ?? ?? 85 C0 74 1F 80 BD 86 00 00 00 01 0F 85 20 03 00 00 48 8D 4D D0";

/// Fallback for curl 8.22.0_3 (LibreSSL 4.3.3, win64-mingw) -- this
/// build negotiates TLS 1.3 against a real server (confirmed live:
/// `curl -v` against the test fixture shows
/// `SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384`), and this
/// LibreSSL build's `ssl3_read_bytes`-equivalent record-layer function
/// is a genuinely different shape from the one `SSL3_READ_BYTES_SIGNATURE`
/// matches above (confirmed empirically, not assumed from version
/// numbers alone: that signature scans this build's `.text` with zero
/// matches). Climbing the real call chain from a model-free anchor
/// (`ws2_32!recv`, then a hardware read-watchpoint on the exact
/// ciphertext buffer it just filled, then `objdump -d` scanning
/// backward from the watchpoint hit to find each enclosing function's
/// true prologue) led to the record-layer orchestrator first -- but
/// that function turned out to take at least 10 arguments (4 in
/// registers, 6 more on the stack, several of which read back as
/// pointer-shaped values whose true count and meaning weren't fully
/// pinned down), too large a surface to safely reimplement a transparent
/// forwarding hook for without real risk of getting an argument wrong
/// and corrupting the target's stack. One level further down, inside
/// that orchestrator's own body, is this signature's actual target: a
/// plain 4-argument AES-GCM cipher-update primitive, confirmed live and
/// unambiguous -- its `out` argument, after the real call returns,
/// read back as the exact literal `"GET / HTTP/1.1"` this project's own
/// test request echoed back. Deliberately hooks here, one layer below
/// the "ideal" record-layer seam, in exchange for a fully-understood,
/// safe-to-replicate ABI. Anchored on the GCM max-plaintext-length
/// constant from the AEAD spec itself (`0xFFFFFFFE0`, i.e. 2^39-256
/// bits) rather than any curl/LibreSSL-internal naming -- confirmed
/// unique (exactly one match) on both this build and the newer
/// 8.23.0_11 build tried for comparison, at two different RVAs, so
/// this pattern is deliberately NOT installed unless the primary
/// `SSL3_READ_BYTES_SIGNATURE` above fails to match first (see
/// `install()`) -- the newer build's primary signature already covers
/// the higher, more correct seam, and hooking both at once would see
/// the same bytes twice.
///
/// **ABI**: `gcm_cipher_update(ctx: *mut c_void, in_buf: *const u8, out_buf: *mut u8, len: usize, extra: usize) -> i32`
/// -- `ctx` is some internal GCM context struct (not the `ssl` pointer
/// itself; used here only as a stable, unique-per-connection key for
/// `resolve_and_alias_socket`, the same role `ssl` plays in the primary
/// hook). Returns `0` on success (confirmed: the caller's own
/// `test eax,eax; jne <error path>` treats non-zero as failure).
///
/// **The 5th argument is real, and matters**: initially missed (hooked
/// with only 4 args, matching what was needed to read the plaintext
/// back during discovery) -- this crashed the target
/// (`STATUS_STACK_BUFFER_OVERRUN`, confirmed live) the first time it
/// ran end to end with a real injected `curl.exe`. `objdump -d`'ing
/// this function's *entire* body (not just its prologue -- the earlier
/// mistake) found a genuine `mov rax, [rbp+0x70]` read partway through,
/// which maps exactly to the standard stack arg5 slot
/// (`[original_rsp+0x28]`) and gets forwarded into `rax` ahead of one
/// of this function's own internal calls through the shared indirect
/// thunk -- almost certainly a GCM key-schedule/Htable pointer the bulk
/// AES-NI path needs. Declaring the hook with all 5 parameters fixes
/// this: `extern "system"` places a 5th integer/pointer parameter on
/// the stack at this exact ABI position automatically, so forwarding
/// it through unchanged needs no manual stack handling.
///
/// **Shrink genuinely works here, growth is best-effort truncation --
/// confirmed live, not inferred, through three successive attempts**:
/// `len` is fixed and already committed by the caller (the outer TLS
/// record's length was parsed from the record header before this
/// function ever runs) -- there is no return-value channel to report
/// back a different byte count the way `ssl3_read_bytes`'s `isize`
/// return does, so a shorter/longer edit can't change what the CALLER
/// thinks it received. Three attempts, each live-tested against the
/// real older build rather than assumed correct from reasoning alone:
/// 1. Naive truncate-only copy: shrink left the untouched tail of
///    `out_buf` holding real leftover plaintext from the genuine
///    decrypt -- a shrunk edit leaked original content instead of
///    applying cleanly. Growth truncated back to `len` arbitrarily,
///    corrupting the record outright (curl: exit 56,
///    `CURLE_RECV_ERROR`, no output).
/// 2. Blind zero-fill of the remainder (closes the leak, but still
///    broke the record for BOTH directions, same exit 56): `out_buf`
///    isn't raw plaintext, it's a TLS 1.3 `TLSInnerPlaintext`
///    (RFC 8446 S5.4): `content || ContentType (1 byte) || zeros
///    (padding)`. Zeroing the trailing `ContentType` byte along with
///    everything else (confirmed live: a genuine unedited trailer here
///    reads back as `0x17`, `ApplicationData`) destroys the record.
/// 3. **What's actually implemented**: reserve exactly that one byte.
///    Scan the ORIGINAL (unedited) buffer backward for its last
///    non-zero byte (robust even if the real record already carried
///    some of its own padding, not just assuming position `len - 1`),
///    write the edited content before it, write that real marker byte
///    right after, zero-pad anything remaining. This is the SAME
///    legitimate TLS-1.3-padding trick this project's rustls QUIC/TLS
///    anchors already use for real growth slack (see
///    `engine/src/ui.rs`'s own `quic_decrypt_growth_exceeds_slack`
///    comment) -- the padding zeros are spec-sanctioned filler, not a
///    hack, as long as the real marker byte stays last. Confirmed live
///    with `curl -v`: a `REQSHRINK:` edit arrives at curl as exactly
///    the edited bytes (`<  / HTT`), clean, no leaked plaintext, no
///    connection error (exit code back to the same `1` the unedited
///    baseline already gets from this fixture's own unrelated HTTP/0.9
///    quirk). A `REQGROW:` edit still can't truly grow -- `out_buf` is
///    sized for exactly `len` by the real caller, no hidden slack
///    confirmed here (unlike rustls's stripped-AEAD-tag case) -- but
///    now truncates to a STRUCTURALLY VALID record (`<  / HTTP/1.1`,
///    confirmed live) instead of a corrupted one, so an over-long edit
///    fails the same safe, silent-truncation way the primary hook's own
///    `edited.len() > len` case already does, rather than tearing down
///    the connection.
const GCM_CIPHER_UPDATE_SIGNATURE: &str = "F3 0F 1E FA 55 41 57 41 56 41 55 41 54 56 57 53 48 83 EC 38 48 8D 6C 24 30 48 89 D3 48 89 CE 48 8B 49 38 4C 01 C9 0F 92 C0 48 BA E0 FF FF FF 0F 00 00 00 48 39 D1 0F 97 C2 08 C2 B8 FF FF FF FF";

unsafe extern "system" fn hooked_ssl3_write_bytes(ssl: *mut c_void, content_type: usize, buf: *const u8, len: usize) -> isize {
    resolve_and_alias_socket(ssl);
    if !buf.is_null() && len > 0 {
        let original = std::slice::from_raw_parts(buf, len).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) =
            capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::OpenSsl, original, order_guard)
        {
            // Same "loop the real call from our own owned buffer until
            // every edited byte is out, then report the ORIGINAL len
            // back" pattern as openssl.rs's hooked_ssl_write -- see this
            // file's own module doc for why a growing edit is genuinely
            // safe here (plain TCP, no QUIC-style pre-committed outer
            // length).
            let real: Ssl3WriteBytesFn = std::mem::transmute(WRITE_TRAMPOLINE_ADDR);
            let mut total_sent = 0usize;
            while total_sent < edited.len() {
                let n = real(ssl, content_type, edited.as_ptr().add(total_sent), edited.len() - total_sent);
                if n <= 0 {
                    return n;
                }
                total_sent += n as usize;
            }
            return len as isize;
        }
    }
    let real: Ssl3WriteBytesFn = std::mem::transmute(WRITE_TRAMPOLINE_ADDR);
    real(ssl, content_type, buf, len)
}

unsafe extern "system" fn hooked_ssl3_read_bytes(ssl: *mut c_void, aux: usize, buf: *mut u8, len: usize) -> isize {
    resolve_and_alias_socket(ssl);
    let real: Ssl3ReadBytesFn = std::mem::transmute(READ_TRAMPOLINE_ADDR);
    let n = real(ssl, aux, buf, len);
    if n > 0 {
        let original = std::slice::from_raw_parts(buf as *const u8, n as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) =
            capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::OpenSsl, original, order_guard)
        {
            // Bounded by the caller's own requested `len` (its real
            // buffer capacity) -- same role openssl.rs's `num` plays
            // for SSL_read.
            let written = edited.len().min(len);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), buf, written);
            if edited.len() > len {
                crate::hooks::report_diagnostic(
                    "libcurl ssl3_read_bytes: edit exceeds caller's requested length, truncating".to_string(),
                );
            }
            if edited.len() != n as usize {
                crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ServerToClient, Source::OpenSsl, edited[..written].to_vec());
            }
            return written as isize;
        }
    }
    n
}

/// See `GCM_CIPHER_UPDATE_SIGNATURE`'s own doc comment for why this
/// exists and why it only ever gets installed as a fallback for a
/// build the primary `hooked_ssl3_read_bytes` signature doesn't match.
unsafe extern "system" fn hooked_gcm_cipher_update(ctx: *mut c_void, in_buf: *const u8, out_buf: *mut u8, len: usize, extra: usize) -> i32 {
    resolve_and_alias_socket(ctx);
    let real: GcmCipherUpdateFn = std::mem::transmute(GCM_READ_TRAMPOLINE_ADDR);
    let ret = real(ctx, in_buf, out_buf, len, extra);
    if ret == 0 && len > 0 {
        let original = std::slice::from_raw_parts(out_buf as *const u8, len).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ctx as usize);
        if let Some(edited) =
            capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::OpenSslGcmRecord, original, order_guard)
        {
            // Unlike `hooked_ssl3_read_bytes`, there's no return-value
            // channel here to report a changed length through -- `len`
            // is already fixed by the TLS record header the caller
            // parsed before this call. A naive blind zero-fill of
            // everything past the edit was tried first and live-tested:
            // it stopped the real bug (shrink was leaking the untouched
            // tail's leftover ORIGINAL plaintext into the delivered
            // data), but it also broke the record outright (curl: exit
            // 56, `CURLE_RECV_ERROR`) -- because `out_buf` isn't just
            // raw plaintext, it's a TLS 1.3 `TLSInnerPlaintext`
            // (RFC 8446 S5.4): `content || ContentType (1 byte) ||
            // zeros (padding)`. Zeroing the LAST byte along with
            // everything else destroys the real `ContentType` marker
            // (confirmed live: the genuine unedited trailer here is a
            // literal `0x17`, i.e. `ApplicationData`), so the record no
            // longer parses as valid at all.
            //
            // Fixed properly instead of just failing safe: this
            // trailing-`ContentType`-byte trick is exactly what this
            // project's rustls QUIC/TLS-1.3 anchors already exploit for
            // real growth slack (see `engine/src/ui.rs`'s own
            // `quic_decrypt_growth_exceeds_slack` comment) -- the
            // padding zeros are a LEGITIMATE, spec-sanctioned filler,
            // not a hack, as long as the real `ContentType` byte stays
            // the last non-zero byte. Scanning the ORIGINAL (unedited)
            // buffer backward for its last non-zero byte finds that
            // marker robustly even if the real record already carried
            // some of its own padding (not just assuming position
            // `len - 1`). Reserve exactly that one byte, write the
            // edited content before it, zero-pad between -- this makes
            // a genuine SHRINK fully correct (live-tested: curl receives
            // exactly the edited bytes, cleanly, no leaked plaintext, no
            // connection error). Growth past `len - 1` bytes of content
            // still can't actually happen -- `out_buf` is sized for
            // exactly `len` by the real caller, there is no hidden slack
            // confirmed here (unlike rustls's stripped-AEAD-tag case) --
            // but the best-effort truncation this now produces is at
            // least a STRUCTURALLY VALID record (correct trailing
            // marker) instead of a corrupted one, so a grown edit fails
            // the same safe way a too-long edit at any other fixed-
            // capacity boundary in this project already does, rather
            // than tearing down the connection.
            if edited.len() == len {
                // Common case, unchanged: exact-length edit, no
                // `ContentType`-trailer games needed -- whatever the
                // caller submitted is trusted as-is, same as every
                // other same-length boundary in this project.
                std::ptr::copy_nonoverlapping(edited.as_ptr(), out_buf, len);
            } else {
                // `out_buf` itself hasn't been written to yet at this
                // point, so it's still the real decrypt's own untouched
                // output -- read the trailing `ContentType` marker
                // straight from there rather than keeping `original`
                // (already moved into `capture_and_maybe_edit` above).
                let content_type_byte = (0..len)
                    .rev()
                    .map(|i| *out_buf.add(i))
                    .find(|&b| b != 0)
                    .unwrap_or(0);
                let available = len - 1; // len > 0 is already checked above
                let written = edited.len().min(available);
                std::ptr::copy_nonoverlapping(edited.as_ptr(), out_buf, written);
                *out_buf.add(written) = content_type_byte;
                if written + 1 < len {
                    std::ptr::write_bytes(out_buf.add(written + 1), 0, len - written - 1);
                }
                crate::hooks::report_diagnostic(
                    "libcurl gcm_cipher_update: edit length differs from fixed record length, repacked as a shorter/padded TLS 1.3 record".to_string(),
                );
                let mut delivered = edited[..written].to_vec();
                delivered.push(content_type_byte);
                crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ServerToClient, Source::OpenSslGcmRecord, delivered);
            }
        }
    }
    ret
}

pub fn install() {
    let Some((read_fn, _lookup_fn, base, executable_sections)) =
        crate::staticssl::resolve_main_module_executable_sections("libcurl static scan")
    else {
        return;
    };

    match crate::go_tls::find_unvalidated(read_fn, base, &executable_sections, &Pattern::parse(SSL3_WRITE_BYTES_SIGNATURE)) {
        Some(write_addr) => {
            crate::hooks::report_diagnostic(format!("libcurl static scan: matched ssl3_write_bytes, addr=0x{write_addr:x}"));
            match unsafe { RawDetour::new(write_addr as *const (), hooked_ssl3_write_bytes as *const ()) } {
                Ok(detour) => {
                    unsafe {
                        WRITE_TRAMPOLINE_ADDR = detour.trampoline() as *const () as usize;
                    }
                    match unsafe { detour.enable() } {
                        Ok(()) => {
                            let _ = WRITE_DETOUR.set(detour);
                            crate::hooks::report_diagnostic("hook installed and enabled: libcurl ssl3_write_bytes".to_string());
                        }
                        Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for libcurl ssl3_write_bytes: {e}")),
                    }
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for libcurl ssl3_write_bytes: {e}")),
            }
        }
        None => crate::hooks::report_diagnostic("libcurl static scan: ssl3_write_bytes signature did not match this process".to_string()),
    }

    match crate::go_tls::find_unvalidated(read_fn, base, &executable_sections, &Pattern::parse(SSL3_READ_BYTES_SIGNATURE)) {
        Some(read_addr) => {
            crate::hooks::report_diagnostic(format!("libcurl static scan: matched ssl3_read_bytes, addr=0x{read_addr:x}"));
            match unsafe { RawDetour::new(read_addr as *const (), hooked_ssl3_read_bytes as *const ()) } {
                Ok(detour) => {
                    unsafe {
                        READ_TRAMPOLINE_ADDR = detour.trampoline() as *const () as usize;
                    }
                    match unsafe { detour.enable() } {
                        Ok(()) => {
                            let _ = READ_DETOUR.set(detour);
                            crate::hooks::report_diagnostic("hook installed and enabled: libcurl ssl3_read_bytes".to_string());
                        }
                        Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for libcurl ssl3_read_bytes: {e}")),
                    }
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for libcurl ssl3_read_bytes: {e}")),
            }
        }
        None => {
            crate::hooks::report_diagnostic("libcurl static scan: ssl3_read_bytes signature did not match this process".to_string());
            match crate::go_tls::find_unvalidated(read_fn, base, &executable_sections, &Pattern::parse(GCM_CIPHER_UPDATE_SIGNATURE)) {
                Some(gcm_addr) => {
                    crate::hooks::report_diagnostic(format!("libcurl static scan: matched gcm_cipher_update fallback, addr=0x{gcm_addr:x}"));
                    match unsafe { RawDetour::new(gcm_addr as *const (), hooked_gcm_cipher_update as *const ()) } {
                        Ok(detour) => {
                            unsafe {
                                GCM_READ_TRAMPOLINE_ADDR = detour.trampoline() as *const () as usize;
                            }
                            match unsafe { detour.enable() } {
                                Ok(()) => {
                                    let _ = GCM_READ_DETOUR.set(detour);
                                    crate::hooks::report_diagnostic("hook installed and enabled: libcurl gcm_cipher_update fallback".to_string());
                                }
                                Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for libcurl gcm_cipher_update fallback: {e}")),
                            }
                        }
                        Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for libcurl gcm_cipher_update fallback: {e}")),
                    }
                }
                None => crate::hooks::report_diagnostic(
                    "libcurl static scan: gcm_cipher_update fallback signature did not match this process either".to_string(),
                ),
            }
        }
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
    if let Some(detour) = GCM_READ_DETOUR.get() {
        unsafe {
            let _ = detour.disable();
        }
    }
}
