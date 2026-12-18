//! Hooks `quic-go`'s own QUIC packet-protection boundary
//! (`github.com/quic-go/quic-go/internal/handshake.(*updatableAEAD).{Open,Seal}`)
//! -- the real per-packet AEAD boundary for a standalone Go QUIC stack,
//! same architectural role as `rustls_quic.rs`'s `PacketKey::
//! {encrypt,decrypt}_in_place` for Rust/`quinn`. NOT covered by
//! `go_tls.rs` at all: per `future_tls_stack_targets` memory, Go's own
//! `crypto/tls` QUIC support only drives the handshake and hands over
//! derived keys -- the actual AEAD packet protection happens entirely
//! inside whichever QUIC library the app uses (`quic-go` here).
//!
//! **Discovery needed no RE at all** (same as `go_tls.rs`'s own
//! targets): `go tool nm` on a real `quic-go`-using binary shows the
//! real, unmangled symbol names directly. `updatableAEAD` wraps the TLS
//! 1.3-negotiated AEAD (AES-GCM or ChaCha20Poly1305, selected per
//! cipher suite via an internal `cipher.AEAD` interface field) and adds
//! the QUIC-specific nonce construction (packet number XOR'd into the
//! IV) on top -- hooking at THIS layer, not the concrete cipher
//! implementation, means one hook point covers every negotiated suite
//! automatically, same reasoning `rustls_quic.rs` already documents for
//! not hooking `ring`/`aws_lc_rs` directly... except here there IS only
//! one layer to pick, `updatableAEAD` being the sole public entry point
//! regardless of backend.
//!
//! **Real signatures, from this project's own `quic-go-echo-server`/
//! `-client` test fixtures** (quic-go v0.66.0, Go 1.27.4, windows/amd64):
//!
//! `Open(dst, src []byte, rcvTime monotime.Time, pn protocol.PacketNumber,
//! kp protocol.KeyPhaseBit, ad []byte) ([]byte, error)` -- hand-applying
//! Go's `ABIInternal` algorithm and confirming against real disassembly
//! (3+ known-field reads: `a.firstSentWithCurrentKey = pn` via R10,
//! the `ErrDecryptionFailed` itab compare via RDI) gives: entry
//! RAX=`a`, RBX/RCX/RDI=`dst.{ptr,len,cap}`, RSI/R8/R9=`src.{ptr,len,cap}`,
//! R10=`rcvTime`, R11=`pn` -- all 9 `ABIInternal` integer registers
//! exhausted. `kp`+`ad` (4 more slots) spill to STACK at
//! `[rsp+0x08]`=kp, `[rsp+0x10..0x28)`=`ad.{ptr,len,cap}` (right above
//! the return address, Go's standard stack-argument-area convention).
//! Return: RAX/RBX/RCX=result `[]byte`, RDI/RSI=`error` itab/data.
//!
//! `Seal(dst, src []byte, pn protocol.PacketNumber, ad []byte) []byte`:
//! entry RAX=`a`, RBX/RCX/RDI=`dst`, RSI/R8/R9=`src`, R10=`pn` (8 of 9
//! registers used). **The genuinely new finding here, confirmed by
//! disassembly, not assumed**: Go's `ABIInternal` does NOT split a
//! multi-word argument across the register/stack boundary -- `ad`
//! needs 3 slots but only 1 register (R11) remained, so the WHOLE of
//! `ad` spills to stack (`[rsp+0x08..0x20)`=`ad.{ptr,len,cap}`) and R11
//! stays unused, rather than `ad.ptr` taking R11 and only `len`/`cap`
//! spilling. `go_tls.rs`'s own two hooked functions never exercised
//! this case (one fit `ABIInternal` exactly, `go_tls.rs`'s `decrypt`
//! never got close to the limit) -- first real confirmation of this
//! specific ABI rule in this project. Return: RAX/RBX/RCX=result `[]byte`
//! (`Seal` tail-returns its own interface-dispatched AEAD call
//! directly, same register convention).
//!
//! **Phase 1 (pure passthrough) stress-tested live 2026-11-29**: 10,000+
//! verified round trips (5 concurrent connections x 1000-2000 rounds
//! each, every echoed message byte-checked), both hooks simultaneously,
//! zero failures -- see `quicgo_phase1_passthrough_working` memory for
//! the full validation history, including one unexplained early hang
//! that was never reproduced again despite extensive follow-up (NOT
//! swept under the rug -- re-open that investigation if it ever
//! recurs).
//!
//! **Phase 2 (this version): the full systemstack switch + real
//! capture/edit, reusing `go_tls.rs`'s own proven `gosave_systemstack_switch`
//! mechanism verbatim** (same signature, same carrying-registers
//! R11/R12/R13/R15, same depth-based stack-pointer restoration -- see
//! that file's own doc comment for why each piece is safe). Genuinely
//! bigger stack bookkeeping than `go_tls.rs`'s own two hooks needed,
//! because `Open`/`Seal` each have TWO separate buffers (`dst` AND
//! `src`, not one) plus `Open`'s extra stack-spilled `kp` argument --
//! every stack-frame offset below was computed by hand from the real
//! ABI above and should be re-derived the same way (not copied blindly)
//! if this ever needs porting to a different quic-go/Go version.
//!
//! **Decrypt (`Open`) direction**: capture-on-the-way-out, same shape
//! as `go_tls.rs`'s own decrypt hook -- call the real `Open` first via
//! the trampoline, then edit the resulting plaintext before returning
//! it. Growth headroom uses the real reported `cap` (the Go slice's
//! own capacity) as the ceiling, same defensive-truncate-with-diagnostic
//! policy as every other capacity-bounded anchor in this project --
//! deliberately NOT assuming `dst` aliases `src`'s own backing array
//! the way `go_tls.rs`'s TCP decrypt could (quic-go's real call site a
//! layer up wasn't traced that deeply; `cap` is the one fact actually
//! guaranteed by the ABI itself).
//!
//! **Encrypt (`Seal`) direction**: edit-before-call, same shape as
//! `go_tls.rs`'s own encrypt hook -- the real ciphertext is a direct
//! function of the (possibly-edited) plaintext `src`, so the switch +
//! capture/edit happens FIRST, then the real `Seal` trampoline is
//! called with the (possibly shrunk) `src.len` substituted in. Growth
//! is declined outright (reported via diagnostic, not guessed at): the
//! caller sizes `src` for exactly its own plaintext length, with no
//! known-safe spare capacity, same reasoning `go_tls.rs`'s own encrypt
//! hook and `rustls_quic.rs`'s `hooked_encrypt_in_place` both already
//! document for their own request-side anchors.
//!
//! **Connection identity**: keyed directly by `a` (the `*updatableAEAD`
//! receiver's own address), same known, already-accepted limitation
//! `rustls_quic.rs` documents for `PacketKey` -- quic-go's 1-RTT send
//! and receive keys are two separate `updatableAEAD` instances, so
//! encrypt/decrypt traffic for one logical connection can land under
//! two different `connection_seq` entries in the Connections panel. Not
//! revisited here, consistent with the existing precedent.

use crate::hooks::capture_and_maybe_edit;
use crate::signature::Pattern;
use retour::RawDetour;
use shared::{Direction, Source};
use std::sync::OnceLock;

static OPEN_DETOUR: OnceLock<RawDetour> = OnceLock::new();
static SEAL_DETOUR: OnceLock<RawDetour> = OnceLock::new();

/// From this project's own `quic-go-echo-server.exe` (quic-go v0.66.0),
/// extracted via `.pdata`/RUNTIME_FUNCTION-validated symbol-table
/// lookup (`go tool nm`, no byte-pattern guessing for discovery) then
/// wildcarded by `sigtool` -- see this file's own module doc for the
/// confirmed real signature/ABI. Re-derive via the same method before
/// trusting this against a different quic-go/Go version.


static mut OPEN_TRAMPOLINE_ADDR: usize = 0;
static mut SEAL_TRAMPOLINE_ADDR: usize = 0;

/// Written once at install time, read by both naked functions below.
/// Shared verbatim with `go_tls.rs` -- same real runtime helper, same
/// address in the same process, no reason to re-derive a second time.
static mut GOSAVE_SYSTEMSTACK_SWITCH_ADDR: usize = 0;

/// Decrypt (`Open`) direction, capture-on-the-way-out -- see this
/// file's own module doc for the full ABI and stack-frame rationale.
///
/// Frame layout (`sub rsp, 0xb0`, offsets relative to post-sub rsp):
///   `[0x00..0x20)` -- scratch staging area for the real `Open` call's
///                     stack args (kp, ad.{ptr,len,cap}), reused once.
///   `[0x20]`=a, `[0x28]`=dst.ptr, `[0x30]`=dst.len, `[0x38]`=dst.cap,
///   `[0x40]`=src.ptr, `[0x48]`=src.len, `[0x50]`=src.cap,
///   `[0x58]`=rcvTime, `[0x60]`=pn, `[0x68]`=kp, `[0x70]`=ad.ptr,
///   `[0x78]`=ad.len, `[0x80]`=ad.cap -- saved incoming args.
///   `[0x88]`=result.ptr, `[0x90]`=result.len, `[0x98]`=result.cap,
///   `[0xa0]`=error.itab, `[0xa8]`=error.data -- saved return values.
#[unsafe(naked)]
unsafe extern "C" fn hooked_open() {
    std::arch::naked_asm!(
        "sub rsp, 0xb0",
        "mov [rsp+0x20], rax",
        "mov [rsp+0x28], rbx",
        "mov [rsp+0x30], rcx",
        "mov [rsp+0x38], rdi",
        "mov [rsp+0x40], rsi",
        "mov [rsp+0x48], r8",
        "mov [rsp+0x50], r9",
        "mov [rsp+0x58], r10",
        "mov [rsp+0x60], r11",
        // Read the caller's stack-passed args (kp, ad) -- original
        // entry rsp = current rsp + 0xb0, so [orig_rsp+0x08] = [rsp+0xb8].
        "mov rax, [rsp+0xb8]",
        "mov [rsp+0x68], rax",
        "mov rax, [rsp+0xc0]",
        "mov [rsp+0x70], rax",
        "mov rax, [rsp+0xc8]",
        "mov [rsp+0x78], rax",
        "mov rax, [rsp+0xd0]",
        "mov [rsp+0x80], rax",
        // --- call the real Open, forwarding every arg unchanged ---
        "mov rax, [rsp+0x68]",
        "mov [rsp+0x00], rax",
        "mov rax, [rsp+0x70]",
        "mov [rsp+0x08], rax",
        "mov rax, [rsp+0x78]",
        "mov [rsp+0x10], rax",
        "mov rax, [rsp+0x80]",
        "mov [rsp+0x18], rax",
        "mov rax, [rsp+0x20]",
        "mov rbx, [rsp+0x28]",
        "mov rcx, [rsp+0x30]",
        "mov rdi, [rsp+0x38]",
        "mov rsi, [rsp+0x40]",
        "mov r8,  [rsp+0x48]",
        "mov r9,  [rsp+0x50]",
        "mov r10, [rsp+0x58]",
        "mov r11, [rsp+0x60]",
        "mov r12, [rip + {open_trampoline}]",
        "call r12",
        // Returns: rax/rbx/rcx=result.{ptr,len,cap}, rdi/rsi=error.{itab,data}.
        "mov [rsp+0x88], rax",
        "mov [rsp+0x90], rbx",
        "mov [rsp+0x98], rcx",
        "mov [rsp+0xa0], rdi",
        "mov [rsp+0xa8], rsi",
        // --- systemstack switch, same mechanism as go_tls.rs's own
        // decrypt hook, verbatim ---
        "mov r11, [rsp+0x20]", // identity = a
        "mov r12, [rsp+0x88]", // result.ptr
        "mov r13, [rsp+0x90]", // result.len
        "mov r15, [rsp+0x98]", // result.cap
        "mov r9, [r14+0x30]",  // r9 = g.m
        "mov rsi, [r9+0x0]",   // rsi = m.g0
        "mov rdx, rsp",        // save current (goroutine-stack) rsp
        "mov r9, [rip + {gosave}]",
        "call r9",
        "mov rdi, r14",
        "mov r14, rsi",
        "mov rsp, [rsi+0x38]",
        "sub rsp, 0x10",
        "and rsp, -16",
        "mov [rsp+0x8], rdi",
        "mov r10, [rdi+0x8]",
        "sub r10, rdx",
        "mov [rsp+0x0], r10",
        // Call the real capture/edit logic on the now-safe g0 stack.
        // Windows x64 convention: rcx/rdx/r8/r9 = identity/ptr/len/cap.
        "mov rcx, r11",
        "mov rdx, r12",
        "mov r8, r13",
        "mov r9, r15",
        "sub rsp, 0x20",
        "call {decrypt_capture}",
        "add rsp, 0x20",
        "mov r15, rax", // new length, carried back across the switch
        // --- switch back ---
        "mov rdi, [rsp+0x8]",
        "mov rsi, [rdi+0x8]",
        "sub rsi, [rsp+0x0]",
        "mov r14, rdi",
        "mov rsp, rsi",
        // Back on the goroutine stack at the original 0xb0 frame.
        "mov [rsp+0x90], r15", // overwrite saved result.len with the (possibly edited) length
        "mov rax, [rsp+0x88]",
        "mov rbx, [rsp+0x90]",
        "mov rcx, [rsp+0x98]",
        "mov rdi, [rsp+0xa0]",
        "mov rsi, [rsp+0xa8]",
        "add rsp, 0xb0",
        "ret",
        open_trampoline = sym OPEN_TRAMPOLINE_ADDR,
        gosave = sym GOSAVE_SYSTEMSTACK_SWITCH_ADDR,
        decrypt_capture = sym go_quic_decrypt_capture,
    );
}

/// Marks the real underlying UDP socket (if `thread_last_socket` can
/// resolve one right now) as TLS-wrapped -- found missing live
/// 2026-12-08 testing the sibling `ngtcp2.rs` module against real
/// HTTP/3 traffic: every QUIC hook that never called this (this module,
/// and `rustls_quic.rs`, now also fixed) was leaking its own captured
/// packets a SECOND time as raw `PlainSocket` noise via `udp.rs`'s own
/// `sendto`/`recvfrom` hooks, since nothing had ever told those hooks
/// this socket's traffic was already being captured elsewhere
/// (`quic_aead.rs`, Chromium's own QUIC, already did this). Deliberately
/// does NOT change this file's own `identity` mechanism above (`a`'s own
/// address) -- this only silences the duplicate raw view, it doesn't
/// touch connection-identity tracking at all.
fn mark_current_socket_wrapped() {
    if let Some(socket) = crate::hooks::thread_last_socket() {
        crate::hooks::mark_tls_wrapped_socket(socket.0 as usize);
    }
}

/// Connection identity for both directions -- see this file's own
/// module doc on why this is `a`'s own address, with the same known
/// limitation `rustls_quic.rs` already accepts for `PacketKey`.
unsafe extern "system" fn go_quic_decrypt_capture(identity: usize, ptr: *mut u8, len: usize, cap: usize) -> usize {
    if ptr.is_null() {
        return len;
    }
    mark_current_socket_wrapped();
    let original = std::slice::from_raw_parts(ptr, len).to_vec();
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity);
    let Some(edited) =
        capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::Quic, original.clone(), order_guard)
    else {
        return len;
    };
    let written = edited.len().min(cap);
    std::ptr::copy_nonoverlapping(edited.as_ptr(), ptr, written);
    if edited.len() > cap {
        crate::hooks::report_diagnostic(
            "quic-go Open: edit exceeds reported buffer capacity, truncating (growth beyond the real Go slice cap isn't supported for this anchor)".to_string(),
        );
    }
    if edited.len() != len {
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ServerToClient, Source::Quic, edited[..written].to_vec());
    }
    written
}

/// Encrypt (`Seal`) direction, edit-before-call -- see this file's own
/// module doc for the full ABI and stack-frame rationale.
///
/// Frame layout (`sub rsp, 0x80`; `[0x00..0x18)` unused -- see below):
///   `[0x18]`=a, `[0x20]`=dst.ptr, `[0x28]`=dst.len, `[0x30]`=dst.cap,
///   `[0x38]`=src.ptr, `[0x40]`=src.len, `[0x48]`=src.cap, `[0x50]`=pn
///   -- saved incoming args. `ad` is never copied anywhere: see below.
///
/// **Tail-calls the real `Seal` (`jmp`, not `call`+`ret`) -- a real
/// correctness fix, not a style choice.** Found live 2026-11-29: a
/// freshly `go`-spawned goroutine (quic-go spawns one per connection,
/// and its very first real work is handling the Initial packet --
/// `(*baseServer).handleInitialImpl`) starts with a small stack that's
/// barely been touched yet, making it the single most likely place in
/// this whole project to actually need a real Go stack-growth event
/// *while one of this project's naked hook frames is still on the
/// stack*. `gosave_systemstack_switch` (see `go_tls.rs`'s own doc
/// comment on it) makes the GC-safe *while parked on g0* -- it does
/// nothing to protect the window after switching back, when this
/// function used to still call the real `Seal` directly (leaving its
/// own frame, which the Go runtime has no function/stack-map metadata
/// for at all, sitting on the stack underneath it). The real crash
/// this produced: `updatableAEAD.Seal` itself hit its own ordinary
/// stack-growth check, `runtime.newstack` tried to walk back through
/// this function's foreign frame, and fatally errored with "unexpected
/// return pc" / "split stack overflow" -- almost certainly the same
/// root cause as phase 1's own "one unexplained early hang... never
/// reproduced again" (rare there because most `Open`/`Seal` calls land
/// on already-warmed-up goroutines; close to guaranteed here because
/// Initial-packet `Seal` doesn't). Since this hook never does anything
/// with `Seal`'s return value (passed straight back to our own caller,
/// same as before), it can fully unwind its own frame and `jmp`
/// straight into the trampoline instead of `call`ing it: by the time
/// `Seal` actually runs, this function's frame is gone from the stack
/// entirely, `Seal`'s own caller (in its eventual `ret`) is the *true*
/// original caller, and any stack growth it needs to do sees a
/// perfectly ordinary, fully Go-describable call chain. This also
/// means `ad` (the one stack-spilled arg) never needs copying to a
/// scratch slot at all: it's never edited, so the true original
/// caller's own stack slots for it (still sitting untouched above this
/// frame the whole time) are exactly where `Seal` expects to find them
/// once this function restores `rsp` to the original entry value
/// before the `jmp`. `go_tls.rs`'s own `hooked_halfconn_encrypt` has
/// the identical latent risk (same call-then-ret shape, same "never
/// touches the return value" contract) -- not fixed here since it
/// isn't the one that's actually crashed, but worth the same fix.
#[unsafe(naked)]
unsafe extern "C" fn hooked_seal() {
    std::arch::naked_asm!(
        "sub rsp, 0x80",
        "mov [rsp+0x18], rax",
        "mov [rsp+0x20], rbx",
        "mov [rsp+0x28], rcx",
        "mov [rsp+0x30], rdi",
        "mov [rsp+0x38], rsi",
        "mov [rsp+0x40], r8",
        "mov [rsp+0x48], r9",
        "mov [rsp+0x50], r10",
        // --- systemstack switch to edit the PLAINTEXT (src) before
        // the real call, same reasoning as go_tls.rs's own encrypt
        // hook: the real ciphertext is a direct function of src ---
        "mov r11, [rsp+0x18]", // identity = a
        "mov r12, [rsp+0x38]", // src.ptr
        "mov r13, [rsp+0x40]", // src.len
        "mov r15, [rsp+0x48]", // src.cap
        "mov r9, [r14+0x30]",
        "mov rsi, [r9+0x0]",
        "mov rdx, rsp",
        "mov r9, [rip + {gosave}]",
        "call r9",
        "mov rdi, r14",
        "mov r14, rsi",
        "mov rsp, [rsi+0x38]",
        "sub rsp, 0x10",
        "and rsp, -16",
        "mov [rsp+0x8], rdi",
        "mov r10, [rdi+0x8]",
        "sub r10, rdx",
        "mov [rsp+0x0], r10",
        "mov rcx, r11",
        "mov rdx, r12",
        "mov r8, r13",
        "mov r9, r15",
        "sub rsp, 0x20",
        "call {encrypt_capture}",
        "add rsp, 0x20",
        "mov r15, rax", // (possibly edited/declined) src.len
        "mov rdi, [rsp+0x8]",
        "mov rsi, [rdi+0x8]",
        "sub rsi, [rsp+0x0]",
        "mov r14, rdi",
        "mov rsp, rsi",
        // --- tail-call the real Seal: fully restore every entry
        // register (substituting the possibly-edited src.len), unwind
        // this frame back to the original entry rsp (re-exposing the
        // true caller's own untouched `ad` stack slots), then `jmp`
        // rather than `call` -- see this function's own doc comment.
        "mov rax, [rsp+0x18]", // a
        "mov rbx, [rsp+0x20]", // dst.ptr
        "mov rcx, [rsp+0x28]", // dst.len
        "mov rdi, [rsp+0x30]", // dst.cap
        "mov rsi, [rsp+0x38]", // src.ptr
        "mov r8,  r15",        // src.len -- possibly edited
        "mov r9,  [rsp+0x48]", // src.cap
        "mov r10, [rsp+0x50]", // pn
        "mov r11, [rip + {seal_trampoline}]",
        "add rsp, 0x80",
        "jmp r11",
        gosave = sym GOSAVE_SYSTEMSTACK_SWITCH_ADDR,
        encrypt_capture = sym go_quic_encrypt_capture,
        seal_trampoline = sym SEAL_TRAMPOLINE_ADDR,
    );
}

/// Growth has no known-safe headroom here at all: unlike TLS's record
/// header (written *after* encryption, from the real output length
/// `Seal` actually produced -- see `go_tls.rs`'s own
/// `go_tls_encrypt_capture`), quic-go's packet packer commits the
/// *outer* QUIC packet's own length field before ever calling `Seal`,
/// based on the plaintext length it itself already decided on. Confirmed
/// the hard way, not assumed, 2026-11-30: a `src.cap`-respecting GROWN
/// edit still silently killed the connection (every retransmission of
/// the edited packet vanished -- the peer's AEAD tag check fails and
/// QUIC drops a failed-auth packet with no signal at all, indistinguish-
/// able from ordinary packet loss). So growth is declined outright, same
/// policy as before.
///
/// **Shrink is NOT declined** (a correction from an earlier version of
/// this function that originally also declined shrink, having hit the
/// exact same connection-killing symptom and initially assumed it was
/// the same root cause): the actual fix, confirmed by cross-referencing
/// `rustls_quic.rs`'s own `hooked_encrypt_in_place_core` (which already
/// solved this identical problem for a different QUIC stack entirely),
/// is to zero-fill the gap a shrink leaves with real QUIC PADDING frames
/// (a single literal `0x00` byte, any run of them valid and ignored --
/// RFC 9000 §19.1) and pass the ORIGINAL, unchanged `len` through to the
/// real `Seal` call rather than the edited, shorter one. That keeps the
/// already-committed outer packet length satisfied exactly, with the
/// "freed" space legitimately explained as padding instead of silently
/// absent. The naive version of this fix -- writing only the shorter
/// edited bytes and returning the shorter length, exactly as the
/// decrypt/`Open` side does for its own (genuinely safe, in-process-only)
/// edits -- is what actually broke the earlier attempt: that path isn't
/// equivalent to padding, and reproduces the exact same packet-drop
/// symptom growth does.
unsafe extern "system" fn go_quic_encrypt_capture(identity: usize, ptr: *mut u8, len: usize, _cap: usize) -> usize {
    if ptr.is_null() {
        return len;
    }
    mark_current_socket_wrapped();
    let original = std::slice::from_raw_parts(ptr, len).to_vec();
    let (connection_seq, chunk_seq, order_guard) = crate::connections().next(identity);
    let Some(edited) =
        capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::Quic, original.clone(), order_guard)
    else {
        return len;
    };
    if edited.len() > len {
        crate::hooks::report_diagnostic(
            "quic-go Seal: edit grows the payload, declining (the outer QUIC packet's own length is already committed before Seal runs -- no safe room to grow into)".to_string(),
        );
        return len;
    }
    let shrunk = edited.len() != len;
    std::ptr::copy_nonoverlapping(edited.as_ptr(), ptr, edited.len());
    if shrunk {
        std::ptr::write_bytes(ptr.add(edited.len()), 0, len - edited.len());
        crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ClientToServer, Source::Quic, edited);
    }
    // Always the ORIGINAL length, matching what the outer packet already
    // committed to -- see this function's own doc comment.
    len
}

#[derive(serde::Deserialize)]
struct KnownSignature {
    label: String,
    open: String,
    seal: String,
}

static KNOWN_SIGNATURES: std::sync::LazyLock<Vec<KnownSignature>> = std::sync::LazyLock::new(|| {
    crate::signatures::load("quic_go", include_str!("../../../signatures/quic_go.json"))
});

pub fn install() {
    let Some((read_fn, lookup_fn, base, executable_sections)) =
        crate::staticssl::resolve_main_module_executable_sections("quic-go static scan")
    else {
        return;
    };

    let Some(gosave_addr) =
        crate::go_tls::find_unvalidated(read_fn, base, &executable_sections, &Pattern::parse(crate::go_tls::GOSAVE_SYSTEMSTACK_SWITCH_SIGNATURE))
    else {
        crate::hooks::report_diagnostic(
            "quic-go static scan: gosave_systemstack_switch signature did not match -- skipping (not a Go binary, or wrong Go version)".to_string(),
        );
        return;
    };
    crate::hooks::report_diagnostic(format!("quic-go static scan: matched gosave_systemstack_switch, addr=0x{gosave_addr:x}"));
    unsafe {
        GOSAVE_SYSTEMSTACK_SWITCH_ADDR = gosave_addr;
    }

    match crate::staticssl::find_validated_any(read_fn, lookup_fn, base, &executable_sections, KNOWN_SIGNATURES.iter().map(|s| (s.label.as_str(), s.open.as_str()))) {
        Some((sig_label, open_addr)) => {
            crate::hooks::report_diagnostic(format!("quic-go static scan: matched (*updatableAEAD).Open via signature '{sig_label}', addr=0x{open_addr:x}"));
            match unsafe { RawDetour::new(open_addr as *const (), hooked_open as *const ()) } {
                Ok(detour) => {
                    unsafe {
                        OPEN_TRAMPOLINE_ADDR = detour.trampoline() as *const () as usize;
                    }
                    match unsafe { detour.enable() } {
                        Ok(()) => {
                            let _ = OPEN_DETOUR.set(detour);
                            crate::hooks::report_diagnostic(
                                "hook installed and enabled: quic-go (*updatableAEAD).Open [PHASE 2: real capture/edit wired in]".to_string(),
                            );
                        }
                        Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for quic-go Open: {e}")),
                    }
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for quic-go Open: {e}")),
            }
        }
        None => crate::hooks::report_diagnostic("quic-go static scan: (*updatableAEAD).Open signature did not match this process".to_string()),
    }

    match crate::staticssl::find_validated_any(read_fn, lookup_fn, base, &executable_sections, KNOWN_SIGNATURES.iter().map(|s| (s.label.as_str(), s.seal.as_str()))) {
        Some((sig_label, seal_addr)) => {
            crate::hooks::report_diagnostic(format!("quic-go static scan: matched (*updatableAEAD).Seal via signature '{sig_label}', addr=0x{seal_addr:x}"));
            match unsafe { RawDetour::new(seal_addr as *const (), hooked_seal as *const ()) } {
                Ok(detour) => {
                    unsafe {
                        SEAL_TRAMPOLINE_ADDR = detour.trampoline() as *const () as usize;
                    }
                    match unsafe { detour.enable() } {
                        Ok(()) => {
                            let _ = SEAL_DETOUR.set(detour);
                            crate::hooks::report_diagnostic(
                                "hook installed and enabled: quic-go (*updatableAEAD).Seal [PHASE 2: real capture/edit wired in]".to_string(),
                            );
                        }
                        Err(e) => crate::hooks::report_diagnostic(format!("failed to enable hook for quic-go Seal: {e}")),
                    }
                }
                Err(e) => crate::hooks::report_diagnostic(format!("failed to create detour for quic-go Seal: {e}")),
            }
        }
        None => crate::hooks::report_diagnostic("quic-go static scan: (*updatableAEAD).Seal signature did not match this process".to_string()),
    }
}

pub fn uninstall() {
    if let Some(detour) = OPEN_DETOUR.get() {
        unsafe {
            let _ = detour.disable();
        }
    }
    if let Some(detour) = SEAL_DETOUR.get() {
        unsafe {
            let _ = detour.disable();
        }
    }
}

/// The signature table lives in `signatures/quic_go.json`; the signature pipeline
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
        assert_eq!(KNOWN_SIGNATURES[0].label, "quic-go-v0.66.0-win32-x64");
        for sig in KNOWN_SIGNATURES.iter() {
        assert!(crate::signatures::is_valid_pattern(&sig.open), "open in {}", sig.label);
        assert!(crate::signatures::is_valid_pattern(&sig.seal), "seal in {}", sig.label);
        }
    }
}
