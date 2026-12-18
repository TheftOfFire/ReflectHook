//! The DLL injected into a target process. `DllMain` is
//! the entry point LoadLibrary calls; everything from there on runs inside
//! someone else's process, so it is deliberately minimal and defensive —
//! a panic or crash here takes the target process down with it.
//!
//! Phase status: DllMain + IPC handshake to the engine are real, and so
//! is real hook installation now — Winsock send/recv is detoured via
//! `retour`. OpenSSL, CreateProcess auto-injection, and UDP
//! (recvfrom/sendto) are the next increment, not yet wired in.

mod cef;
mod connections;
mod electron_aead;
mod gnutls;
mod go_tls;
mod quic_go;
mod hooks;
mod ipc;
mod libcurl;
mod lsquic;
mod protobuf;
mod mbedtls;
mod neqo;
mod netty_tcnative;
mod ngtcp2;
mod nss;
mod openssl;
mod overlapped;
mod pending;
mod process;
mod quic_aead;
mod rustls;
mod rustls_quic;
mod signature;
mod signatures;
mod staticssl;
mod udp;
mod uwebsockets;
mod winsock;
mod wolfssl;

use std::sync::OnceLock;
use windows::Win32::Foundation::HINSTANCE;
use windows::Win32::System::SystemServices::{
    DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH,
};

static ENGINE_CONNECTION: OnceLock<ipc::EngineConnection> = OnceLock::new();
static PENDING: OnceLock<pending::PendingRegistry> = OnceLock::new();
static CONNECTIONS: OnceLock<connections::ConnectionTracker> = OnceLock::new();

/// Lazily-initialized accessors — `OnceLock` rather than a `const`-initialized
/// `static` because `HashMap::new()` (inside both registries) isn't const-
/// evaluable. Lazy-on-first-use means no explicit init-order dependency on
/// `on_attach` either.
pub(crate) fn pending() -> &'static pending::PendingRegistry {
    PENDING.get_or_init(pending::PendingRegistry::default)
}

pub(crate) fn connections() -> &'static connections::ConnectionTracker {
    CONNECTIONS.get_or_init(connections::ConnectionTracker::default)
}

// Win32's BOOL is just a 32-bit int ABI-wise (TRUE = 1, FALSE = 0); windows-rs
// doesn't expose a public wrapper type for it in this version, so we return
// the underlying i32 directly rather than chase an internal/unstable path.
#[no_mangle]
#[allow(non_snake_case)]
extern "system" fn DllMain(_hinst: HINSTANCE, reason: u32, _reserved: *mut core::ffi::c_void) -> i32 {
    match reason {
        DLL_PROCESS_ATTACH => {
            // Do the real work on a fresh thread, not inside DllMain itself —
            // taking the loader lock while trying to connect a named pipe or
            // install hooks is a classic way to deadlock the host process.
            std::thread::spawn(on_attach);
        }
        DLL_PROCESS_DETACH => {
            hooks::uninstall_all();
        }
        _ => {}
    }
    1 // TRUE
}

fn on_attach() {
    let pid = std::process::id();
    match ipc::connect(pid) {
        Ok(conn) => {
            let _ = ENGINE_CONNECTION.set(conn);
            // A panic here (e.g. from the hook-installation path) would
            // otherwise unwind silently off the end of this spawned
            // thread with no visible trace in either the engine's
            // diagnostics or the target's own stderr — caught explicitly
            // so a bug in our own code is at least observable instead of
            // looking identical to "nothing happened."
            let result = std::panic::catch_unwind(|| {
                hooks::install_all(ENGINE_CONNECTION.get().unwrap());
            });
            match result {
                Ok(()) => {}
                Err(payload) => {
                    let msg = payload
                        .downcast_ref::<String>()
                        .map(|s| s.as_str())
                        .or_else(|| payload.downcast_ref::<&str>().copied())
                        .unwrap_or("<non-string panic payload>");
                    hooks::report_diagnostic(format!("on_attach: install_all PANICKED: {msg}"));
                }
            }
            // Sent either way — a caught panic means nothing more is
            // going to attempt installing either, so "still working" is
            // just as wrong to keep showing as it would be after a clean
            // finish.
            if let Some(engine) = ENGINE_CONNECTION.get() {
                let _ = engine.send(&shared::HookToEngine::InstallComplete { process_id: pid });
            }
        }
        Err(e) => {
            // No engine to talk to (e.g. injected manually without the
            // engine running) — fail safe by not hooking anything rather
            // than hooking into a void.
            eprintln!("hookcore: failed to connect to engine: {e}");
        }
    }
}
