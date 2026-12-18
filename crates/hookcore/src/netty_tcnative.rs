//! Hooks netty-tcnative's JNI-level `writeToSSL`/`readFromSSL` native
//! methods (declared on `io.netty.internal.tcnative.SSL`) — the real
//! plaintext/ciphertext boundary for a Java app using Netty with
//! `SslProvider.OPENSSL` (the native netty-tcnative/BoringSSL path,
//! distinct from JSSE/Conscrypt, which `java-agent` already covers via
//! JVM bytecode instrumentation instead of a native DLL hook).
//!
//! Neither function is a DLL export — `inspect_native_exports` on a
//! real `netty_tcnative_windows_x86_64.dll` (from
//! `netty-tcnative-boringssl-static` 2.0.71.Final) shows only
//! `JNI_OnLoad`/`JNI_OnUnload`. Both are registered dynamically via
//! `RegisterNatives` inside `JNI_OnLoad`, so there's no name to resolve
//! via `GetProcAddress`/a PDB at all — confirmed live 2026-11-27 via a
//! JNI-string-table walk (see `find_jni_method`'s own doc for the
//! technique) against that exact DLL, extracted straight from the real
//! Maven Central jar (`META-INF/native/netty_tcnative_windows_x86_64.dll`
//! inside the artifact).
//!
//! **ABI**, confirmed via the two functions' shared JNI type-signature
//! string (`(JJI)I`) plus their actual disassembly (`r8`→`ssl`,
//! `r9`→`address`, `[rsp+0x50]`→`len` after the standard `sub rsp,0x28`
//! JNI-trampoline prologue): `(JNIEnv*, jclass, long ssl, long address,
//! int len) -> int`. `address` is the real plaintext/ciphertext buffer
//! — a raw native memory address (a Java `DirectByteBuffer`'s backing
//! memory), not a `jbyteArray` — netty-tcnative's own public Java API
//! uses this convention everywhere to avoid JNI array-pinning overhead
//! on the hot path. Both `writeToSSL`/`readFromSSL` are themselves thin
//! trampolines: three null/range checks (`ssl != 0`, `address != 0`,
//! `len >= 0`, each throwing a Java exception on failure), then a tail
//! jump into the real internal work function — hooked here at the
//! trampoline itself rather than chasing that internal target, since
//! the trampoline is the stable, by-construction-reachable boundary
//! (same reasoning `electron_aead.rs`/`uwebsockets.rs` hook the public
//! `SSL_read`/`SSL_write` API instead of an internal record-layer
//! function) and it already hands us `ssl`/`address`/`len` validated
//! and unpacked from the JNI calling convention.
//!
//! **Growth is safe on both directions**, though for two different
//! reasons. `readFromSSL`'s `address` buffer is sized by the caller to
//! `len` (the requested max read), and the actual bytes used (`n`, the
//! return value) is `<= len` by construction — same real headroom-up-
//! to-the-full-buffer-capacity pattern `openssl.rs`'s/`uwebsockets.rs`'s
//! own `hooked_ssl_read` already use. `writeToSSL`'s `address` buffer
//! has no slack of its own, but doesn't need any: `writeToSSL` (same
//! contract as `SSL_write`) takes a caller-supplied pointer and just
//! reads `len` bytes from wherever it points, so the edit is written
//! from its OWN memory and the real call looped until it's all out,
//! exactly `openssl.rs`'s own `hooked_ssl_write` — see that function's
//! doc comment for why a first attempt that wrote back into `address`
//! and returned a short count was a real, confirmed bug (not just a
//! theoretical one): netty's own retry-on-partial-write loop interpreted
//! the short count as "only part of the original message went out" and
//! replayed the untouched remainder of the original buffer right behind
//! it, silently reassembling close to the original length on the wire.

use crate::hooks::capture_and_maybe_edit;
use crate::staticssl::{safe_read, ReadProcessMemoryFn, RtlLookupFunctionEntryFn};
use retour::GenericDetour;
use shared::{Direction, Source};
use std::ffi::c_void;
use std::sync::OnceLock;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};

type WriteToSslFn = unsafe extern "system" fn(*mut c_void, *mut c_void, i64, i64, i32) -> i32;
type ReadFromSslFn = unsafe extern "system" fn(*mut c_void, *mut c_void, i64, i64, i32) -> i32;

static WRITE_HOOK: OnceLock<GenericDetour<WriteToSslFn>> = OnceLock::new();
static READ_HOOK: OnceLock<GenericDetour<ReadFromSslFn>> = OnceLock::new();

/// Finds `name`'s real function address inside the module spanning
/// `[module_base, module_base + module_size)` via a two-pass JNI-
/// string-table walk — no PDB, no export (see module doc):
///
/// 1. Find `name`'s own NUL-terminated ASCII bytes anywhere in the
///    module's memory. This is the *target* a `JNINativeMethod.name`
///    field would point at, not the field itself.
/// 2. Find an 8-byte little-endian pointer elsewhere in the SAME module
///    whose value equals that string's address — this IS the
///    `JNINativeMethod.name` field, i.e. the start of the
///    `{name, signature, fnPtr}` struct `RegisterNatives` was called
///    with. Confirmed live 2026-11-27: `writeToSSL`'s and
///    `readFromSSL`'s struct entries sit back-to-back (24 bytes apart,
///    matching `sizeof(JNINativeMethod)` on LLP64) in `.rdata`, in the
///    same order as the string table — found independently per name
///    here anyway rather than assuming that adjacency holds on a
///    future build (a convenient coincidence on one build is not a
///    structural guarantee — see `feedback_second_build_verification`
///    memory on exactly this kind of assumption).
/// 3. Read the function pointer at `struct_addr + 16` (skipping the
///    `name`/`signature` pointers, 8 bytes each on LLP64) and confirm
///    it's a genuine function entry via `RtlLookupFunctionEntry` before
///    trusting it — same validation every other byte-derived address
///    in this crate requires.
fn find_jni_method(
    read_fn: ReadProcessMemoryFn,
    lookup_fn: RtlLookupFunctionEntryFn,
    module_base: usize,
    module_size: usize,
    name: &str,
) -> Option<usize> {
    let image = unsafe { safe_read(read_fn, module_base, module_size) }?;

    let mut needle = name.as_bytes().to_vec();
    needle.push(0);
    let string_offset = find_bytes(&image, &needle)?;
    let string_addr = (module_base + string_offset) as u64;

    let needle_ptr = string_addr.to_le_bytes();
    let struct_offset = find_bytes(&image, &needle_ptr)?;
    if struct_offset + 24 > image.len() {
        return None;
    }
    let fn_ptr_bytes: [u8; 8] = image[struct_offset + 16..struct_offset + 24].try_into().ok()?;
    let fn_addr = u64::from_le_bytes(fn_ptr_bytes) as usize;
    if fn_addr == 0 {
        return None;
    }

    let mut image_base_out: u64 = 0;
    let entry = unsafe { lookup_fn(fn_addr as u64, &mut image_base_out, std::ptr::null_mut()) };
    if entry.is_null() {
        return None;
    }
    let begin_rva = unsafe { (*entry).begin_address } as usize;
    if module_base + begin_rva != fn_addr {
        return None;
    }
    Some(fn_addr)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Every currently-loaded module's `(base, size)` — deliberately not
/// filtered by name. Unlike `uwebsockets.rs`'s `.node` addon (whose
/// filename at least carries a predictable `uws_win32_x64_` prefix),
/// netty-tcnative's native library is extracted by Netty's own
/// `NativeLibraryLoader` to a randomized temp filename with no fixed
/// prefix to match on at all — the JNI-string-table walk itself is
/// what identifies the right module, not its name.
fn enumerate_modules() -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, 0) else {
            return out;
        };
        let mut entry = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        if Module32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                out.push((entry.modBaseAddr as usize, entry.modBaseSize as usize));
                if Module32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    out
}

pub fn install() {
    if WRITE_HOOK.get().is_some() && READ_HOOK.get().is_some() {
        return;
    }
    let Some(read_fn_ptr) = crate::hooks::resolve_export("kernel32.dll", "ReadProcessMemory") else {
        return;
    };
    let Some(lookup_fn_ptr) = crate::hooks::resolve_export("ntdll.dll", "RtlLookupFunctionEntry") else {
        return;
    };
    let read_fn: ReadProcessMemoryFn = unsafe { std::mem::transmute(read_fn_ptr) };
    let lookup_fn: RtlLookupFunctionEntryFn = unsafe { std::mem::transmute(lookup_fn_ptr) };

    for (base, size) in enumerate_modules() {
        if size == 0 {
            continue;
        }
        let Some(write_addr) = find_jni_method(read_fn, lookup_fn, base, size, "writeToSSL") else {
            continue;
        };
        let Some(read_addr) = find_jni_method(read_fn, lookup_fn, base, size, "readFromSSL") else {
            continue;
        };
        crate::hooks::report_diagnostic(format!(
            "netty-tcnative JNI scan: matched module @ 0x{base:x}, writeToSSL=0x{write_addr:x} readFromSSL=0x{read_addr:x}"
        ));
        let write_fn: WriteToSslFn = unsafe { std::mem::transmute(write_addr as *const c_void) };
        let read_fn2: ReadFromSslFn = unsafe { std::mem::transmute(read_addr as *const c_void) };
        install_at(write_fn, hooked_write_to_ssl, &WRITE_HOOK, "writeToSSL");
        install_at(read_fn2, hooked_read_from_ssl, &READ_HOOK, "readFromSSL");
        return;
    }
    crate::hooks::report_diagnostic(
        "netty-tcnative JNI scan: no loaded module had both writeToSSL and readFromSSL".to_string(),
    );
}

fn install_at<F>(target: F, detour: F, slot: &OnceLock<GenericDetour<F>>, label: &str)
where
    F: retour::Function + Copy,
{
    match unsafe { GenericDetour::<F>::new(target, detour) } {
        Ok(hook) => {
            if let Err(e) = unsafe { hook.enable() } {
                crate::hooks::report_diagnostic(format!("failed to enable hook for {label} (netty-tcnative): {e}"));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!("hook installed and enabled: {label} (netty-tcnative)"));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!("failed to create detour for {label} (netty-tcnative): {e}"));
        }
    }
}

pub fn uninstall() {
    if let Some(hook) = WRITE_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
    if let Some(hook) = READ_HOOK.get() {
        unsafe {
            let _ = hook.disable();
        }
    }
}

/// Encrypt/request direction (plaintext -> ciphertext, client to
/// server). Both grow and shrink are fully safe here, same reasoning
/// `openssl.rs`'s own `hooked_ssl_write` already established for the
/// exact same underlying contract: `writeToSSL` (like `SSL_write`)
/// takes a caller-supplied pointer and reads `len` bytes from
/// *wherever it points* -- it has no idea, and no way to check,
/// whether that's the original Java `address` or a completely
/// separate buffer. So the edit is written from its OWN memory (never
/// back into `address`, which may be smaller than a grown edit and is,
/// per the JNI contract, the caller's to free/reuse once this call
/// returns anyway), looped until the whole thing is accepted (`len`'s
/// real contract, confirmed by this trampoline's own disassembly: it
/// tail-jumps into BoringSSL's real `SSL_write`-equivalent, which can
/// legitimately accept fewer bytes than asked in one call and expects
/// the caller to retry the remainder -- returning a short count to
/// *our* caller instead of looping ourselves was the original, real
/// bug this comment replaces: Netty's own retry loop interpreted that
/// short count as "only part of the ORIGINAL message went out" and
/// called `writeToSSL` again with the untouched remainder of the
/// original buffer, silently reassembling something close to the
/// original length right back onto the wire -- confirmed live
/// 2026-11-27, a `RESPSHRINK` edit had zero effect on the real
/// decrypted bytes the client received until this fix). Once the full
/// edited buffer is out, the ORIGINAL `len` is reported back so the
/// caller sees its own request as fully satisfied, never retrying.
unsafe extern "system" fn hooked_write_to_ssl(env: *mut c_void, clazz: *mut c_void, ssl: i64, address: i64, len: i32) -> i32 {
    if address != 0 && len > 0 {
        let buf = address as *const u8;
        let original = std::slice::from_raw_parts(buf, len as usize).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) =
            capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ClientToServer, Source::NettyTcnative, original, order_guard)
        {
            let mut total_sent = 0usize;
            while total_sent < edited.len() {
                let n = crate::hooks::wait_for_hook(&WRITE_HOOK).call(
                    env,
                    clazz,
                    ssl,
                    edited.as_ptr().add(total_sent) as i64,
                    (edited.len() - total_sent) as i32,
                );
                if n <= 0 {
                    return n;
                }
                total_sent += n as usize;
            }
            if edited.len() > len as usize {
                crate::hooks::report_edit_outcome(connection_seq, chunk_seq, Direction::ClientToServer, Source::NettyTcnative, edited);
            }
            return len;
        }
    }
    crate::hooks::wait_for_hook(&WRITE_HOOK).call(env, clazz, ssl, address, len)
}

/// Decrypt/response direction (ciphertext -> plaintext, server to
/// client). Real growth headroom up to the caller's full declared
/// `len` (the actual bytes used, `n`, is `<= len` by construction) --
/// same bound `openssl.rs`'s/`uwebsockets.rs`'s own `hooked_ssl_read`
/// already use for their caller-owned buffers.
unsafe extern "system" fn hooked_read_from_ssl(env: *mut c_void, clazz: *mut c_void, ssl: i64, address: i64, len: i32) -> i32 {
    let n = crate::hooks::wait_for_hook(&READ_HOOK).call(env, clazz, ssl, address, len);
    if n > 0 && address != 0 {
        let original_len = n as usize;
        let buf = address as *mut u8;
        let original = std::slice::from_raw_parts(buf as *const u8, original_len).to_vec();
        let (connection_seq, chunk_seq, order_guard) = crate::connections().next(ssl as usize);
        if let Some(edited) =
            capture_and_maybe_edit(connection_seq, chunk_seq, Direction::ServerToClient, Source::NettyTcnative, original, order_guard)
        {
            let written = edited.len().min(len as usize);
            std::ptr::copy_nonoverlapping(edited.as_ptr(), buf, written);
            if edited.len() > original_len {
                crate::hooks::report_edit_outcome(
                    connection_seq, chunk_seq, Direction::ServerToClient, Source::NettyTcnative, edited[..written].to_vec(),
                );
            }
            return written as i32;
        }
    }
    n
}
