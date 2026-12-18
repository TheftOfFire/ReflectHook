//! Locates `SSL_write`/`SSL_read` inside a process's own main executable
//! by byte-signature scanning, for targets that statically link OpenSSL
//! (no `GetProcAddress`-able export exists in that case — see
//! `openssl.rs`'s module docs for why that path comes up empty for them).
//! Confirmed real target, not speculative: Node.js (v24.12.0 and v22.23.3,
//! both bundled OpenSSL 3.5.4 on Windows x64) embeds a complete OpenSSL
//! build directly in `node.exe`, nothing in a separate DLL at all.
//!
//! Deliberately scoped to exactly the signatures below — this is the
//! fragile-by-nature half of the project's TLS coverage (see the
//! discussion this module's signatures came out of): a signature is
//! tied to one exact library build, compiler, and optimization level,
//! and silently stops matching the moment any of those change. Adding
//! coverage for a different Node version, or a different statically-
//! linked library entirely, means repeating the same reverse-engineering
//! process (REA/Ghidra against a real sample) that produced these, not
//! just appending a config entry.
//!
//! Safety approach: a signature match alone isn't trusted. Windows x64
//! requires every real function to have an entry in the image's
//! exception directory (`.pdata`) for stack unwinding — even in a fully
//! stripped release binary, this is an ABI requirement, not optional
//! debug info. `RtlLookupFunctionEntry` (the same API the OS itself uses
//! for unwinding) is used here to confirm a byte-pattern match actually
//! lands exactly on a real function's entry point before it's ever
//! trusted enough to hook — turning "these bytes happened to match
//! somewhere" into "these bytes matched *and* the OS agrees a function
//! genuinely starts there."

use crate::openssl::{self, SslReadFn, SslWriteFn};
use crate::signature::Pattern;
use std::ffi::c_void;
use windows::core::PCSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W,
    TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleA;

#[derive(serde::Deserialize)]
struct KnownSignature {
    label: String,
    ssl_write: String,
    ssl_read: String,
}

/// Two confirmed-real entries so far: Node.js v24.12.0 and v22.23.3 on
/// Windows x64 (bundled OpenSSL 3.5.4). Both extracted via REA/Ghidra
/// against real installed copies — Ghidra's own Function ID analyzer
/// independently matched and named these functions from its bundled
/// OpenSSL signatures, which is how they were located in the first
/// place; the patterns below are this crate's own re-derivation from
/// the actual instruction bytes at those addresses, not a copy of
/// Ghidra's database.
///
/// The two entries share essentially no bytes beyond generic compiler
/// prologue boilerplate (`SUB RSP, imm`) — different stack-canary
/// handling, different control flow, `SSL_write` not even inlined the
/// same way (v22's is a thin bounds-check wrapper tail-calling into a
/// shared internal function; v24's inlines more directly). Confirms
/// each build genuinely needs its own extracted signature; a pattern
/// from one version was not expected to, and does not, generalize to
/// the other.
static KNOWN_SIGNATURES: std::sync::LazyLock<Vec<KnownSignature>> = std::sync::LazyLock::new(|| {
    crate::signatures::load("staticssl", include_str!("../../../signatures/staticssl.json"))
});

pub(crate) fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}
pub(crate) fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

pub(crate) const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// `RUNTIME_FUNCTION` (x64): `{BeginAddress, EndAddress, UnwindInfoAddress}`,
/// all RVAs. Defined directly here for the same reason as every other
/// hand-defined ABI struct in this crate — a single field we read, not
/// worth chasing windows-rs's exact type for.
#[repr(C)]
pub(crate) struct RuntimeFunction {
    pub(crate) begin_address: u32,
    end_address: u32,
    unwind_info_address: u32,
}

pub(crate) type ReadProcessMemoryFn =
    unsafe extern "system" fn(*mut c_void, *const c_void, *mut c_void, usize, *mut usize) -> i32;
pub(crate) type RtlLookupFunctionEntryFn =
    unsafe extern "system" fn(u64, *mut u64, *mut c_void) -> *const RuntimeFunction;

/// Pseudo-handle Windows documents as always meaning "the current
/// process" — valid as a `HANDLE` without ever calling `GetCurrentProcess`.
pub(crate) const CURRENT_PROCESS_PSEUDO_HANDLE: usize = usize::MAX;

/// Reads `len` bytes at `addr` in this same process via `ReadProcessMemory`
/// rather than a raw pointer dereference — a bad range returns an error
/// instead of crashing with an access violation, which matters here since
/// we're about to walk a whole PE image, not memory we already know is
/// valid like every other hook in this crate operates on.
pub(crate) unsafe fn safe_read(read_fn: ReadProcessMemoryFn, addr: usize, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut bytes_read = 0usize;
    let ok = read_fn(
        CURRENT_PROCESS_PSEUDO_HANDLE as *mut c_void,
        addr as *const c_void,
        buf.as_mut_ptr() as *mut c_void,
        len,
        &mut bytes_read,
    );
    if ok == 0 || bytes_read != len {
        return None;
    }
    Some(buf)
}

/// Scans the main module's executable sections for a known signature set
/// and, for each match confirmed by `RtlLookupFunctionEntry`, hooks it
/// through the same `openssl.rs` hook bodies the dynamic-export path
/// uses — a statically-linked `SSL_write`/`SSL_read` is captured/edited
/// identically to a dynamically-loaded one once hooked, only *finding*
/// it differs.
/// Resolves `ReadProcessMemory`/`RtlLookupFunctionEntry`, the main module's
/// base address, and its executable sections — the shared PE-walking setup
/// every byte-signature scanner in this crate needs before it can start
/// looking for anything. Any failure along the way reports its own
/// diagnostic and returns `None`; callers just bail on `None`.
pub(crate) fn resolve_main_module_executable_sections(
    diagnostic_prefix: &str,
) -> Option<(ReadProcessMemoryFn, RtlLookupFunctionEntryFn, usize, Vec<(u32, u32)>)> {
    let base = unsafe {
        match GetModuleHandleA(PCSTR::null()) {
            Ok(h) if !h.is_invalid() => h.0 as usize,
            _ => {
                crate::hooks::report_diagnostic(format!(
                    "{diagnostic_prefix}: couldn't resolve the main module's base address"
                ));
                return None;
            }
        }
    };
    resolve_executable_sections_at(base, diagnostic_prefix)
}

/// Same PE-walking as `resolve_main_module_executable_sections`, but for
/// a module base the CALLER has already resolved some other way (e.g.
/// via a Toolhelp module snapshot, for a module whose exact filename
/// isn't known ahead of time) — `uwebsockets.rs`'s own target lives in a
/// SEPARATE `.node` addon DLL, not the host process's main module at
/// all, so it can't use `GetModuleHandleA(NULL)` the way every signature
/// in this file's own `KNOWN_SIGNATURES` does.
pub(crate) fn resolve_executable_sections_at(
    base: usize,
    diagnostic_prefix: &str,
) -> Option<(ReadProcessMemoryFn, RtlLookupFunctionEntryFn, usize, Vec<(u32, u32)>)> {
    let Some(read_fn_ptr) = crate::hooks::resolve_export("kernel32.dll", "ReadProcessMemory") else {
        crate::hooks::report_diagnostic(format!(
            "{diagnostic_prefix}: kernel32.dll!ReadProcessMemory not found, skipping"
        ));
        return None;
    };
    let Some(lookup_fn_ptr) = crate::hooks::resolve_export("ntdll.dll", "RtlLookupFunctionEntry") else {
        crate::hooks::report_diagnostic(format!(
            "{diagnostic_prefix}: ntdll.dll!RtlLookupFunctionEntry not found, skipping"
        ));
        return None;
    };
    let read_fn: ReadProcessMemoryFn = unsafe { std::mem::transmute(read_fn_ptr) };
    let lookup_fn: RtlLookupFunctionEntryFn = unsafe { std::mem::transmute(lookup_fn_ptr) };

    let dos = unsafe { safe_read(read_fn, base, 0x40) }?;
    if read_u16(&dos, 0) != 0x5A4D {
        return None; // not "MZ" — shouldn't happen for our own process image, fail quiet
    }
    let e_lfanew = read_u32(&dos, 0x3C) as usize;

    // Covers the PE signature, file header, a generously-sized optional
    // header, and up to ~90 section headers — comfortably enough for any
    // real executable; if it isn't, the section loop below just reads
    // fewer sections than exist rather than panicking.
    let nt = unsafe { safe_read(read_fn, base + e_lfanew, 0x1000) }?;
    if read_u32(&nt, 0) != 0x0000_4550 {
        return None; // not "PE\0\0"
    }
    let number_of_sections = read_u16(&nt, 4 + 2) as usize;
    let size_of_optional_header = read_u16(&nt, 4 + 16) as usize;
    let section_table_offset = 4 + 20 + size_of_optional_header;

    let mut executable_sections: Vec<(u32, u32)> = Vec::new(); // (virtual_address, virtual_size)
    for i in 0..number_of_sections {
        let off = section_table_offset + i * 40;
        if off + 40 > nt.len() {
            break;
        }
        let virtual_size = read_u32(&nt, off + 8);
        let virtual_address = read_u32(&nt, off + 12);
        let characteristics = read_u32(&nt, off + 36);
        if characteristics & IMAGE_SCN_MEM_EXECUTE != 0 {
            executable_sections.push((virtual_address, virtual_size));
        }
    }

    Some((read_fn, lookup_fn, base, executable_sections))
}

/// Finds the first currently-loaded module whose own base name (not its
/// full path) starts with `prefix`, case-insensitively, and returns its
/// base address. Uses a Toolhelp module snapshot rather than
/// `GetModuleHandleA` — that needs an EXACT name; both `uwebsockets.rs`
/// (whose addon's filename varies by the host Node's ABI version) and
/// `cef.rs` (whose host executable name varies per embedding app, but
/// whose `libcef.dll` module name is always the same) need a prefix
/// match instead. Moved here from `uwebsockets.rs` once `cef.rs` needed
/// the identical lookup — shared, not duplicated.
pub(crate) fn find_module_by_prefix(prefix: &str) -> Option<usize> {
    let prefix_lower = prefix.to_ascii_lowercase();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, 0).ok()?;
        let mut entry = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = None;
        if Module32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let name_len = entry.szModule.iter().position(|&c| c == 0).unwrap_or(entry.szModule.len());
                let name = String::from_utf16_lossy(&entry.szModule[..name_len]);
                if name.to_ascii_lowercase().starts_with(&prefix_lower) {
                    found = Some(entry.modBaseAddr as usize);
                    break;
                }
                if Module32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        found
    }
}

pub fn install() {
    let Some((read_fn, lookup_fn, base, executable_sections)) =
        resolve_main_module_executable_sections("static OpenSSL scan")
    else {
        return;
    };

    for sig in KNOWN_SIGNATURES.iter() {
        if openssl::write_hook_installed() && openssl::read_hook_installed() {
            return; // dynamic path (or an earlier signature) already covered both
        }
        let write_pattern = Pattern::parse(&sig.ssl_write);
        let read_pattern = Pattern::parse(&sig.ssl_read);

        let write_addr = find_validated(read_fn, lookup_fn, base, &executable_sections, &write_pattern);
        let read_addr = find_validated(read_fn, lookup_fn, base, &executable_sections, &read_pattern);

        match (write_addr, read_addr) {
            (Some(w), Some(r)) => {
                crate::hooks::report_diagnostic(format!(
                    "static OpenSSL scan: matched signature set '{}', SSL_write=0x{:x} SSL_read=0x{:x}",
                    &sig.label, w, r
                ));
                let write_fn: SslWriteFn = unsafe { std::mem::transmute(w as *const c_void) };
                let read_fn2: SslReadFn = unsafe { std::mem::transmute(r as *const c_void) };
                openssl::install_static_write(&sig.label, write_fn);
                openssl::install_static_read(&sig.label, read_fn2);
                return;
            }
            _ => {
                crate::hooks::report_diagnostic(format!(
                    "static OpenSSL scan: signature set '{}' did not match this process",
                    &sig.label
                ));
            }
        }
    }
}

/// Scans every executable section for `pattern`; for each byte match,
/// confirms it with `RtlLookupFunctionEntry` before accepting it. Returns
/// the first validated absolute address, if any. `pub(crate)` — shared
/// with `rustls.rs`'s own static-signature scan, same underlying need
/// (a statically-linked function with no export to resolve instead).
pub(crate) fn find_validated(
    read_fn: ReadProcessMemoryFn,
    lookup_fn: RtlLookupFunctionEntryFn,
    base: usize,
    sections: &[(u32, u32)],
    pattern: &Pattern,
) -> Option<usize> {
    for &(virtual_address, virtual_size) in sections {
        if virtual_size == 0 || pattern.len() > virtual_size as usize {
            continue;
        }
        let Some(section_bytes) = (unsafe { safe_read(read_fn, base + virtual_address as usize, virtual_size as usize) })
        else {
            continue;
        };
        for hit_offset in pattern.scan(&section_bytes) {
            let rva = virtual_address as usize + hit_offset;
            let candidate_addr = (base + rva) as u64;
            let mut image_base_out: u64 = 0;
            let entry = unsafe { lookup_fn(candidate_addr, &mut image_base_out, std::ptr::null_mut()) };
            if entry.is_null() {
                continue;
            }
            let begin_rva = unsafe { (*entry).begin_address } as usize;
            if begin_rva == rva {
                return Some(base + rva);
            }
        }
    }
    None
}

/// Tries each `(label, pattern)` in order and returns the label and address
/// of the first one that matches. This is what lets a stack keep several
/// signatures -- one per known build -- so the pipeline can append a new
/// build without disturbing the old ones.
pub(crate) fn find_validated_any<'a>(
    read_fn: ReadProcessMemoryFn,
    lookup_fn: RtlLookupFunctionEntryFn,
    base: usize,
    sections: &[(u32, u32)],
    patterns: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<(&'a str, usize)> {
    for (label, spec) in patterns {
        if let Some(addr) = find_validated(read_fn, lookup_fn, base, sections, &Pattern::parse(spec)) {
            return Some((label, addr));
        }
    }
    None
}

/// The signature table now lives in `signatures/staticssl.json`: this fails
/// the build if that file stops parsing (the loader would otherwise
/// quietly yield an empty table) or loses a known entry.
#[cfg(test)]
mod signature_data_tests {
    #[allow(unused_imports)]
    use super::*;

    #[test]
    fn known_signatures_load_from_json() {
    // at least: the signature pipeline appends new entries, so never pin the exact count
    assert!(KNOWN_SIGNATURES.len() >= 2);
    assert_eq!(KNOWN_SIGNATURES[0].label, "node-v24.12.0-openssl-3.5.4-x64");
    assert!(KNOWN_SIGNATURES[0].ssl_write.starts_with("48 83 EC 38 48 8B 05 ?? ?? ?? ??"));
    assert!(KNOWN_SIGNATURES[1].ssl_read.ends_with("48 83 C4 28 C3"));
    assert!(KNOWN_SIGNATURES
        .iter()
        .all(|s| crate::signatures::is_valid_pattern(&s.ssl_write) && crate::signatures::is_valid_pattern(&s.ssl_read)));
    }
}
