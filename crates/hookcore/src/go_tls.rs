//! Hooks Go's `crypto/tls.(*halfConn).decrypt`/`encrypt` -- cipher-agnostic
//! record-layer functions, architecturally identical in role to rustls's
//! own `RecordLayer::decrypt_incoming` (see `rustls.rs`'s own doc
//! comment). See `go_tls_signature_fetch_howto.md` (once written) for the
//! full derivation; summary here:
//!
//! **Discovery needed no RE at all**: Go binaries keep real, unmangled
//! function names by default (even "release" builds -- Go does not strip
//! symbols unless explicitly told to, and even then keeps `pclntab` for
//! panic/stack-trace support) -- `go tool nm <binary>` or plain
//! `nm`/`objdump -t` shows `crypto/tls.(*halfConn).decrypt` and
//! `...encrypt` directly.
//!
//! **Calling convention is genuinely novel for this project**: Go does
//! NOT use the Windows x64 C calling convention at all. Since Go 1.17,
//! amd64 Go uses its own register-based ABI (`ABIInternal`), documented
//! at `$GOROOT/src/cmd/compile/abi-internal.md`. Applying that
//! documented algorithm by hand to `decrypt(record []byte) ([]byte,
//! recordType, error)` and confirming against real disassembly
//! (confirmed live 2026-11-16, matched on the first attempt):
//! - Entry: RAX=`hc` (receiver), RBX=`record.ptr`, RCX=`record.len`,
//!   RDI=`record.cap`.
//! - Return: RAX=`plaintext.ptr`, RBX=`plaintext.len`, RCX=
//!   `plaintext.cap`, RDI=`recordType` byte, RSI=`error` itab,
//!   R8=`error` data.
//! - R14 is Go's dedicated "current goroutine" (`g`) register --
//!   confirmed via `cmpw $0x304,0x18(%rax)` reading `hc.version` (0x0304
//!   = TLS 1.3) and `cmp 0x10(%r14),%r12` (the universal Go stack-growth
//!   check every Go function begins with).
//!
//! **The genuinely new risk, unique to this stack**: a goroutine's own
//! stack is small, growable, and *relocatable* -- Go's runtime can copy
//! it and rewrite every pointer into it, but only for frames it
//! recognizes via its own compiler-generated stack maps. Native (Rust)
//! code has no such metadata. Confirmed via published prior art (not
//! just this project's own worry) that real attempts to hook Go
//! functions from native code hit exactly this: MetalBear's "Hooking Go
//! from Rust" writeup hit a `runtime: unexpected return pc` crash from
//! stack overflow on the goroutine stack, fixed by switching to Go's own
//! "system stack" (`g0`) before running non-Go code -- the same
//! transition Go's runtime itself does for every cgo call
//! (`runtime.asmcgocall`). No published shortcut avoids this; Quarkslab's
//! own series says the only way around it is writing the hook logic in
//! Go itself (not usable here). See `GOSAVE_SYSTEMSTACK_SWITCH_SIGNATURE`
//! below for this project's own, Windows-specific derivation of that
//! mechanism (neither published write-up found covers Windows, and
//! neither covers `ABIInternal` functions -- both only demonstrate the
//! easier stack-based `ABI0` case).
//!
//! **Validated incrementally, in three phases** (a bug in the
//! stack-switch dance is far harder to diagnose than a bug in "does the
//! call even forward correctly," so each layer of risk was tested in
//! isolation before adding the next): phase 1 (pure passthrough, no
//! switch) -- 24 clean calls; phase 2a (switch added, trivial no-op on
//! g0) -- 6 more clean calls; **phase 2b (this version)**: the real
//! `capture_and_maybe_edit` integration, decrypt direction only so far
//! -- `go_tls_decrypt_capture`'s own doc comment covers the plaintext
//! buffer's real, non-guessed growth headroom.

use crate::hooks::capture_and_maybe_edit;
use crate::signature::Pattern;
use retour::RawDetour;
use shared::{Direction, Source};
use std::arch::naked_asm;
use std::sync::OnceLock;

static DECRYPT_DETOUR: OnceLock<RawDetour> = OnceLock::new();
static ENCRYPT_DETOUR: OnceLock<RawDetour> = OnceLock::new();

// `crypto/tls.(*halfConn).decrypt`'s own prologue, from this project's
// own `echo-client-go.exe`/`echo-server-go.exe` test fixtures (Go
// 1.27.4, windows/amd64). The stack-growth check's own constant
// (`-0xa0`) plus the two struct-offset reads (`0x10(%r14)`,
// `0x18(%rax)` -- wait, see note below) make this distinctive without
// needing any relocation-sensitive bytes wildcarded at all.
//
// NOTE: this signature, and the struct offsets used throughout this
// file, are specific to Go 1.27.4 on windows/amd64 -- Go's own struct
// layouts (and possibly this exact codegen pattern) can change between
// versions. Re-derive via the same method (real disassembly of a fresh
// build) before trusting this against a different Go version.
const HALFCONN_DECRYPT_SIGNATURE: &str = "4C 8D A4 24 60 FF FF FF 4D 3B 66 10 0F 86 ?? ?? \
     ?? ?? 55 48 89 E5 48 81 EC 18 01 00 00 48 89 9C \
     24 30 01 00 00 48 85 C9 0F 86 ?? ?? ?? ?? 48 83 \
     F9 05";

/// `crypto/tls.(*halfConn).encrypt`'s own prologue, from this project's
/// own test fixtures (Go 1.27.4, windows/amd64) -- the stack-growth
/// check, the exact `$0x1a8` frame-size constant, the six incoming-
/// register saves at their exact stack offsets, and the
/// `cmpq $0x0,0x20(%rax)` read of `hc.cipher` (confirming RAX=hc, same
/// as decrypt) make this long enough (82 bytes) to be distinctive
/// without wildcarding anything beyond the one relative jump's target.
const HALFCONN_ENCRYPT_SIGNATURE: &str = "4C 8D A4 24 D0 FE FF FF 4D 3B 66 10 0F 86 ?? ?? \
     ?? ?? 55 48 89 E5 48 81 EC A8 01 00 00 48 89 9C \
     24 C0 01 00 00 4C 89 94 24 F0 01 00 00 4C 89 9C \
     24 F8 01 00 00 48 89 8C 24 C8 01 00 00 48 89 B4 \
     24 D8 01 00 00 4C 89 84 24 E0 01 00 00 48 83 78 \
     20 00";

/// `gosave_systemstack_switch` -- a real, always-present Go runtime
/// helper (exists in every Go binary that can make a syscall, which is
/// effectively all of them) that safely "parks" the current goroutine's
/// scheduling state (`g.sched.{pc,sp,bp}`) before a stack switch, so
/// Go's own GC/stack-growth machinery knows this goroutine is
/// temporarily suspended on a system stack rather than trying to walk
/// through a foreign (non-Go) frame. This is the actual mechanism that
/// makes the whole approach GC-safe -- calling this REAL function
/// (confirmed present via `nm`) rather than reimplementing its logic.
/// Operates directly on R14 (no TLS lookup) -- confirmed via its own
/// disassembly, and consistent with R14 already being valid on entry to
/// any ABIInternal-adjacent code.
pub(crate) const GOSAVE_SYSTEMSTACK_SWITCH_SIGNATURE: &str = "4C 8D 0D ?? ?? ?? ?? 4D 89 4E 40 4C 8D 4C 24 08 \
     4D 89 4E 38 49 89 6E 60 4D 8B 4E 50 4D 85 C9 74 \
     05 E8 ?? ?? ?? ?? C3";

/// Written once at install time, read by the naked function via a
/// RIP-relative load (same pattern as `DECRYPT_TRAMPOLINE_ADDR`).
static mut GOSAVE_SYSTEMSTACK_SWITCH_ADDR: usize = 0;

/// Plain, unvalidated byte-pattern scan -- `gosave_systemstack_switch`
/// is a tiny `NOSPLIT` leaf routine with no stack frame to unwind
/// through, so Go's compiler plausibly never emitted a `.pdata`
/// `RUNTIME_FUNCTION` entry for it at all (confirmed empirically
/// 2026-11-16: `staticssl::find_validated`'s `RtlLookupFunctionEntry`
/// check rejects it even though the byte pattern is correct, while the
/// SAME check correctly validates `(*halfConn).decrypt`, a normal
/// compiled function). The signature is long and specific enough (33
/// bytes, encoding this project's own derived `g`/`m` struct offsets)
/// that skipping validation here is a reasonable, deliberate exception,
/// not a general relaxation of this project's usual validation
/// standard.
pub(crate) fn find_unvalidated(
    read_fn: crate::staticssl::ReadProcessMemoryFn,
    base: usize,
    sections: &[(u32, u32)],
    pattern: &Pattern,
) -> Option<usize> {
    for &(virtual_address, virtual_size) in sections {
        if virtual_size == 0 || pattern.len() > virtual_size as usize {
            continue;
        }
        let Some(section_bytes) = (unsafe { crate::staticssl::safe_read(read_fn, base + virtual_address as usize, virtual_size as usize) })
        else {
            continue;
        };
        if let Some(hit_offset) = pattern.scan(&section_bytes).into_iter().next() {
            return Some(base + virtual_address as usize + hit_offset);
        }
    }
    None
}

/// Phase 2b: the full systemstack switch PLUS the real capture/edit
/// logic (`go_tls_decrypt_capture`, below) running on the g0 side.
///
/// Mirrors `runtime.asmcgocall.abi0`'s own real technique exactly
/// (confirmed via its real disassembly in this project's own compiled
/// Go binaries -- see this module's own top doc comment): the original
/// `g` pointer and a "depth" value (`g.stack.hi - rsp`, NOT the raw `rsp`
/// itself) get transported across the stack switch via registers and
/// then saved onto the NEW (g0) stack, specifically so that if Go's
/// copying stack-growth relocates the ORIGINAL goroutine's stack while
/// we're away (on g0), recomputing `fresh_stack_hi - depth` after
/// returning still gives the correct restored stack pointer even though
/// the absolute address changed.
#[unsafe(naked)]
unsafe extern "C" fn hooked_halfconn_decrypt() {
    naked_asm!(
        // Entry (Go ABIInternal): rax=hc, rbx=record.ptr, rcx=record.len,
        // rdi=record.cap, r14=g (valid, maintained by the real Go caller).
        "sub rsp, 0x40",
        "mov [rsp+0x00], rax", // hc -- permanent slot, never overwritten again
        "mov [rsp+0x08], rbx", // record.ptr
        "mov [rsp+0x10], rcx", // record.len
        "mov [rsp+0x18], rdi", // record.cap
        // Call the real original decrypt, Go ABI, args unchanged. RAX
        // still holds `hc` untouched since entry -- exactly the register
        // the real call's receiver needs, no reload required.
        "mov rbx, [rsp+0x08]",
        "mov rcx, [rsp+0x10]",
        "mov rdi, [rsp+0x18]",
        "mov r11, [rip + {trampoline}]",
        "call r11",
        // Returns: rax=plaintext.ptr, rbx=plaintext.len, rcx=plaintext.cap,
        // rdi=recordType, rsi=error.itab, r8=error.data. r14 still valid
        // (a normal Go-to-Go call preserves it).
        "mov [rsp+0x08], rax",
        "mov [rsp+0x10], rbx",
        "mov [rsp+0x18], rcx",
        "mov [rsp+0x20], rdi",
        "mov [rsp+0x28], rsi",
        "mov [rsp+0x30], r8",
        // Carry hc + the plaintext ptr/len/cap across the systemstack
        // switch via R11/R12/R13/R15. Safe per real Go runtime source
        // (`$GOROOT/src/runtime/asm_amd64.s`'s `gosave_systemstack_switch`):
        // in its normal (non-aborting) path it clobbers ONLY R9 (its own
        // scratch register) and only READS R14/RBP -- every other GPR,
        // including these four, is provably untouched by that call.
        "mov r11, [rsp+0x00]", // hc
        "mov r12, rax",        // plaintext.ptr
        "mov r13, rbx",        // plaintext.len
        "mov r15, rcx",        // plaintext.cap
        // --- systemstack switch out ---
        "mov r9, [r14+0x30]",  // r9 = g.m
        "mov rsi, [r9+0x0]",   // rsi = m.g0 (g0)
        "mov rdx, rsp",        // rdx = current rsp, saved BEFORE the switch
        "mov r9, [rip + {gosave}]",
        "call r9", // gosave_systemstack_switch() -- operates on r14, no args, no return value
        "mov rdi, r14",        // rdi = original g (transport across the switch)
        "mov r14, rsi",        // current-g := g0
        "mov rsp, [rsi+0x38]", // switch stack: rsp := g0.sched.sp
        "sub rsp, 0x10",
        "and rsp, -16",
        "mov [rsp+0x8], rdi",  // save original g on the NEW stack
        "mov r10, [rdi+0x8]",  // r10 = original_g.stack.hi (rdi still = original g)
        "sub r10, rdx",        // r10 = depth = stack.hi - original_rsp
        "mov [rsp+0x0], r10",  // save depth on the NEW stack
        // Call the real capture/edit logic on the now-safe g0 stack.
        // Windows x64 convention: rcx/rdx/r8/r9 = hc/ptr/len/cap. Returns
        // the (possibly edited/truncated) new length in RAX.
        "mov rcx, r11",
        "mov rdx, r12",
        "mov r8, r13",
        "mov r9, r15",
        "sub rsp, 0x20",
        "call {capture}",
        "add rsp, 0x20",
        "mov r15, rax", // new length -- carried through the switch-back
        // --- systemstack switch back ---
        "mov rdi, [rsp+0x8]",  // rdi = original g
        "mov rsi, [rdi+0x8]",  // rsi = FRESH read of stack.hi (stack may have moved)
        "sub rsi, [rsp+0x0]",  // rsi = restored rsp = fresh_stack_hi - depth
        "mov r14, rdi",        // restore current-g
        "mov rsp, rsi",        // restore stack pointer -- back on the original goroutine stack
        // Our saved return values are still at [rsp+0x08..0x38), exactly
        // as left before the switch -- except plaintext.len, which we
        // overwrite with the (possibly edited) length from R15.
        "mov rax, [rsp+0x08]",
        "mov rbx, r15",
        "mov rcx, [rsp+0x18]",
        "mov rdi, [rsp+0x20]",
        "mov rsi, [rsp+0x28]",
        "mov r8,  [rsp+0x30]",
        "add rsp, 0x40",
        "ret",
        trampoline = sym DECRYPT_TRAMPOLINE_ADDR,
        gosave = sym GOSAVE_SYSTEMSTACK_SWITCH_ADDR,
        capture = sym go_tls_decrypt_capture,
    );
}

/// Connection identity. `hc` (the `*halfConn` receiver) ALONE is not
/// sufficient: Go's `tls.Conn` embeds BOTH halves as adjacent VALUE
/// fields (`in, out halfConn` in `$GOROOT/src/crypto/tls/conn.go`), so
/// decrypt's `hc` (`&conn.in`) and encrypt's `hc` (`&conn.out`) are two
/// different addresses within the SAME `Conn` -- confirmed live
/// 2026-11-18 landing under two different `connection_seq` values in the
/// Connections panel for one real connection.
///
/// The fix is NOT `thread_last_socket()` (rustls TCP/QUIC's own fix for
/// the equivalent problem) -- tried first, confirmed NOT to work for Go
/// specifically: Go's own M:N goroutine scheduler can resume a
/// goroutine's blocking I/O on a *different* OS thread between the read
/// and write side of the very same connection (its netpoller is
/// IOCP-based on Windows), so the per-thread "most recently touched
/// socket" map doesn't reliably carry across a request/response pair the
/// way it does for the simpler, more thread-stable call patterns rustls
/// was fixed for.
///
/// Instead: normalize by the real, MEASURED (not computed from Go
/// source's field types -- actual struct layout, including any padding,
/// is what matters) byte offset between `in` and `out` within `Conn`.
/// Measured live 2026-11-18 by diagnostic-printing both raw `hc`
/// addresses for a single real connection: encrypt's `hc` was always
/// exactly this many bytes above decrypt's `hc`. Specific to Go
/// 1.27.4/windows-amd64 -- re-measure the same way for other versions.
const HALFCONN_IN_OUT_OFFSET: usize = 0x98;

/// Decrypt's own `hc` (`&conn.in`) is used as-is -- the canonical,
/// lower-address half both directions normalize to.
fn identity_for_decrypt(hc: usize) -> usize {
    hc
}

/// Encrypt's `hc` (`&conn.out`) is normalized back down to `&conn.in`'s
/// address so it lands under the same `connection_seq` as decrypt's.
fn identity_for_encrypt(hc: usize) -> usize {
    hc.saturating_sub(HALFCONN_IN_OUT_OFFSET)
}

/// Phase 2b: the real capture/edit integration, running as a normal
/// (non-naked) Rust function on the now-safe g0 stack. Called via the
/// Windows x64 convention (rcx/rdx/r8/r9 = hc/ptr/len/cap -- the naked
/// function sets these up right before `call`), since once we're off the
/// Go-ABI boundary there's no reason not to use the ordinary calling
/// convention. Returns the length that should actually be reported back
/// to the real Go caller.
///
/// `cap` is genuinely usable growth headroom, not a guess: Go's own
/// `$GOROOT/src/crypto/tls/conn.go` decrypts via
/// `c.Open(payload[:0], nonce, payload, additionalData)` -- `payload[:0]`
/// keeps the SAME backing array and capacity as the still-encrypted
/// `payload` it's slicing from, so the AEAD open writes plaintext
/// in-place over the ciphertext in that one buffer. The returned
/// plaintext's `len` is shorter than its `cap` by at least the AEAD
/// tag's size (and, for TLS 1.3, any padding + the trailing real
/// `ContentType` byte already stripped before we ever see it) -- the
/// exact same "tag slack" headroom shape already confirmed and used for
/// rustls's QUIC decrypt anchor.
unsafe extern "system" fn go_tls_decrypt_capture(hc: usize, ptr: *mut u8, len: usize, cap: usize) -> usize {
    if ptr.is_null() {
        return len;
    }
    let original = std::slice::from_raw_parts(ptr, len).to_vec();
    let identity_key = identity_for_decrypt(hc);
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key);
    let Some(edited) =
        capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::GoTls, original.clone(), order_guard)
    else {
        return len;
    };
    let written = edited.len().min(cap);
    std::ptr::copy_nonoverlapping(edited.as_ptr(), ptr, written);
    if edited.len() > cap {
        crate::hooks::report_diagnostic(
            "Go crypto/tls decrypt: edit exceeds existing buffer capacity, truncating (growth beyond the AEAD tag/padding slack isn't supported for this anchor)"
                .to_string(),
        );
    }
    if edited.len() != len {
        // Same "withhold display until we know what actually got
        // written" treatment as every other growing/shrinking-capable
        // anchor in this project (see `report_edit_outcome`'s own doc
        // comment) -- a same-length edit never needs this.
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ServerToClient, Source::GoTls, edited[..written].to_vec());
    }
    written
}

/// Written once at install time with the real trampoline address
/// (`RawDetour::trampoline()`), read by the naked function above via a
/// RIP-relative load. A `static` rather than a parameter because naked
/// functions can't take normal Rust parameters.
static mut DECRYPT_TRAMPOLINE_ADDR: usize = 0;

/// Request/encrypt direction. Entry/return ABI derived the same way as
/// decrypt's (hand-apply Go's documented `ABIInternal` algorithm to
/// `encrypt(record, payload []byte, rand io.Reader) ([]byte, error)`,
/// then confirm against real disassembly) -- confirmed live 2026-11-18:
/// - Entry: RAX=`hc`, RBX/RCX/RDI=`record.{ptr,len,cap}`,
///   RSI/R8/R9=`payload.{ptr,len,cap}`, R10/R11=`rand.{itab,data}` --
///   all 9 ABIInternal integer registers consumed exactly, confirmed by
///   cross-checking the nil-cipher fast path's own
///   `append(record, payload...)`/`runtime.growslice` call against the
///   real `cap`/`len`/`num` arguments it passes.
/// - Return: RAX/RBX/RCX=result `[]byte` ptr/len/cap, RDI/RSI=`error`
///   itab/data -- only 5 of the 9 slots used (no third return value,
///   unlike decrypt's `recordType`), confirmed from the real epilogue at
///   every `ret` site in the function.
///
/// Unlike decrypt, editing has to happen *before* the real call -- the
/// real ciphertext is a direct function of the (possibly-edited)
/// plaintext `payload`, so this hook does the systemstack switch +
/// capture/edit FIRST, then calls the real `encrypt` trampoline
/// afterward on the original goroutine stack with the (possibly
/// shrunk) `payload.len` substituted in, exactly mirroring
/// `hooked_seal_append_tag`'s own ordering rationale in `rustls.rs`.
#[unsafe(naked)]
unsafe extern "C" fn hooked_halfconn_encrypt() {
    naked_asm!(
        // Entry (Go ABIInternal): rax=hc, rbx/rcx/rdi=record.{ptr,len,cap},
        // rsi/r8/r9=payload.{ptr,len,cap}, r10/r11=rand.{itab,data}.
        "sub rsp, 0x50",
        "mov [rsp+0x00], rax", // hc
        "mov [rsp+0x08], rbx", // record.ptr
        "mov [rsp+0x10], rcx", // record.len
        "mov [rsp+0x18], rdi", // record.cap
        "mov [rsp+0x20], rsi", // payload.ptr
        "mov [rsp+0x28], r8",  // payload.len
        "mov [rsp+0x30], r9",  // payload.cap
        "mov [rsp+0x38], r10", // rand.itab
        "mov [rsp+0x40], r11", // rand.data
        // Carry hc + payload.ptr/len/cap across the systemstack switch
        // via R11/R12/R13/R15 -- same registers, same safety argument
        // as the decrypt hook (see its own comment): proven untouched
        // by `gosave_systemstack_switch`'s real, normal-path behavior.
        "mov r11, [rsp+0x00]", // hc
        "mov r12, [rsp+0x20]", // payload.ptr
        "mov r13, [rsp+0x28]", // payload.len
        "mov r15, [rsp+0x30]", // payload.cap
        // --- systemstack switch out ---
        "mov r9, [r14+0x30]",  // r9 = g.m
        "mov rsi, [r9+0x0]",   // rsi = m.g0 (g0)
        "mov rdx, rsp",        // rdx = current rsp, saved BEFORE the switch
        "mov r9, [rip + {gosave}]",
        "call r9", // gosave_systemstack_switch()
        "mov rdi, r14",        // rdi = original g
        "mov r14, rsi",        // current-g := g0
        "mov rsp, [rsi+0x38]", // switch stack
        "sub rsp, 0x10",
        "and rsp, -16",
        "mov [rsp+0x8], rdi",
        "mov r10, [rdi+0x8]",
        "sub r10, rdx",
        "mov [rsp+0x0], r10",
        // Call the real capture/edit logic on the now-safe g0 stack.
        // Windows x64 convention: rcx/rdx/r8/r9 = hc/ptr/len/cap. Returns
        // the (possibly edited/declined) payload length in RAX.
        "mov rcx, r11",
        "mov rdx, r12",
        "mov r8, r13",
        "mov r9, r15",
        "sub rsp, 0x20",
        "call {capture}",
        "add rsp, 0x20",
        "mov r15, rax", // new payload.len -- carried through the switch-back
        // --- systemstack switch back ---
        "mov rdi, [rsp+0x8]",
        "mov rsi, [rdi+0x8]",
        "sub rsi, [rsp+0x0]",
        "mov r14, rdi",
        "mov rsp, rsi",
        // Reload the real original's arguments from the permanent
        // slots, substituting the (possibly edited) payload.len from
        // R15, then call the real encrypt trampoline on the original
        // goroutine stack. R12 holds the trampoline address (loaded
        // first, since R11 is a live argument -- rand.itab -- by the
        // time of the call, unlike the decrypt hook where R11 was free).
        "mov r12, [rip + {trampoline}]",
        "mov rax, [rsp+0x00]", // hc
        "mov rbx, [rsp+0x08]", // record.ptr
        "mov rcx, [rsp+0x10]", // record.len
        "mov rdi, [rsp+0x18]", // record.cap
        "mov rsi, [rsp+0x20]", // payload.ptr
        "mov r9,  [rsp+0x30]", // payload.cap (unchanged)
        "mov r10, [rsp+0x38]", // rand.itab
        "mov r11, [rsp+0x40]", // rand.data
        "mov r8,  r15",        // payload.len -- possibly edited
        "call r12",
        // Returns: rax/rbx/rcx=result.{ptr,len,cap}, rdi/rsi=error.{itab,data}.
        // Passed through to our own caller completely unmodified.
        "add rsp, 0x50",
        "ret",
        trampoline = sym ENCRYPT_TRAMPOLINE_ADDR,
        gosave = sym GOSAVE_SYSTEMSTACK_SWITCH_ADDR,
        capture = sym go_tls_encrypt_capture,
    );
}

/// Phase 2b for the encrypt direction -- mirrors `go_tls_decrypt_capture`
/// (see its own doc comment for the general shape), but editing happens
/// on the PLAINTEXT `payload` before the real call, and growth is
/// declined outright rather than truncated: unlike decrypt's AEAD-tag
/// slack, there's no known-safe spare capacity to grow into here (the
/// caller's buffer was sized for the ORIGINAL plaintext length), and a
/// truncated-but-still-longer-than-intended plaintext would silently
/// corrupt the message rather than just dropping extra bytes -- same
/// reasoning `hooked_seal_append_tag` already documents in `rustls.rs`.
unsafe extern "system" fn go_tls_encrypt_capture(hc: usize, ptr: *mut u8, len: usize, cap: usize) -> usize {
    if ptr.is_null() {
        return len;
    }
    let original = std::slice::from_raw_parts(ptr, len).to_vec();
    let identity_key = identity_for_encrypt(hc);
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity_key);
    let Some(edited) =
        capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::GoTls, original.clone(), order_guard)
    else {
        return len;
    };
    if edited.len() > cap {
        crate::hooks::report_diagnostic(
            "Go crypto/tls encrypt: edit exceeds existing buffer capacity, declining (growth not supported for this anchor)".to_string(),
        );
        return len;
    }
    let written = edited.len();
    std::ptr::copy_nonoverlapping(edited.as_ptr(), ptr, written);
    if written != len {
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ClientToServer, Source::GoTls, edited);
    }
    written
}

/// Written once at install time, same pattern as `DECRYPT_TRAMPOLINE_ADDR`.
static mut ENCRYPT_TRAMPOLINE_ADDR: usize = 0;

pub fn install() {
    let Some((read_fn, lookup_fn, base, executable_sections)) =
        crate::staticssl::resolve_main_module_executable_sections("Go crypto/tls static scan")
    else {
        return;
    };

    // Required from phase 2a onward (the systemstack switch itself).
    // Unvalidated scan (see `find_unvalidated`'s own doc comment for
    // why `gosave_systemstack_switch` specifically can't go through the
    // usual `.pdata`-validated path) -- fatal if not found, since
    // calling through a null/wrong address here would be unsafe.
    let Some(gosave_addr) = find_unvalidated(read_fn, base, &executable_sections, &Pattern::parse(GOSAVE_SYSTEMSTACK_SWITCH_SIGNATURE)) else {
        crate::hooks::report_diagnostic(
            "Go crypto/tls static scan: gosave_systemstack_switch signature did not match -- skipping (not a Go binary, or wrong Go version)".to_string(),
        );
        return;
    };
    crate::hooks::report_diagnostic(format!("Go crypto/tls static scan: matched gosave_systemstack_switch, addr=0x{gosave_addr:x}"));
    unsafe {
        GOSAVE_SYSTEMSTACK_SWITCH_ADDR = gosave_addr;
    }

    let Some(decrypt_addr) =
        crate::staticssl::find_validated(read_fn, lookup_fn, base, &executable_sections, &Pattern::parse(HALFCONN_DECRYPT_SIGNATURE))
    else {
        crate::hooks::report_diagnostic("Go crypto/tls static scan: (*halfConn).decrypt signature did not match this process".to_string());
        return;
    };
    crate::hooks::report_diagnostic(format!("Go crypto/tls static scan: matched (*halfConn).decrypt, addr=0x{decrypt_addr:x}"));

    match unsafe { RawDetour::new(decrypt_addr as *const (), hooked_halfconn_decrypt as *const ()) } {
        Ok(detour) => {
            unsafe {
                DECRYPT_TRAMPOLINE_ADDR = detour.trampoline() as *const () as usize;
            }
            match unsafe { detour.enable() } {
                Ok(()) => {
                    let _ = DECRYPT_DETOUR.set(detour);
                    crate::hooks::report_diagnostic(
                        "hook installed and enabled: Go crypto/tls (*halfConn).decrypt [PHASE 2b: real capture/edit wired in]".to_string(),
                    );
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for Go (*halfConn).decrypt: {e}")),
            }
        }
        Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for Go (*halfConn).decrypt: {e}")),
    }

    let Some(encrypt_addr) =
        crate::staticssl::find_validated(read_fn, lookup_fn, base, &executable_sections, &Pattern::parse(HALFCONN_ENCRYPT_SIGNATURE))
    else {
        crate::hooks::report_diagnostic("Go crypto/tls static scan: (*halfConn).encrypt signature did not match this process".to_string());
        return;
    };
    crate::hooks::report_diagnostic(format!("Go crypto/tls static scan: matched (*halfConn).encrypt, addr=0x{encrypt_addr:x}"));

    match unsafe { RawDetour::new(encrypt_addr as *const (), hooked_halfconn_encrypt as *const ()) } {
        Ok(detour) => {
            unsafe {
                ENCRYPT_TRAMPOLINE_ADDR = detour.trampoline() as *const () as usize;
            }
            match unsafe { detour.enable() } {
                Ok(()) => {
                    let _ = ENCRYPT_DETOUR.set(detour);
                    crate::hooks::report_diagnostic(
                        "hook installed and enabled: Go crypto/tls (*halfConn).encrypt [PHASE 2b: real capture/edit wired in]".to_string(),
                    );
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for Go (*halfConn).encrypt: {e}")),
            }
        }
        Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for Go (*halfConn).encrypt: {e}")),
    }
}

pub fn uninstall() {
    if let Some(detour) = DECRYPT_DETOUR.get() {
        unsafe {
            let _ = detour.disable();
        }
    }
    if let Some(detour) = ENCRYPT_DETOUR.get() {
        unsafe {
            let _ = detour.disable();
        }
    }
}
