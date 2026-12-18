//! Loopback TCP client, connecting back to the engine's shared listener
//! (see `engine::ipc`). Deliberately synchronous/blocking and std-only —
//! no async runtime inside the injected DLL. Pulling tokio into every
//! process we hook would add real weight and a real chance of colliding
//! with whatever runtime assumptions the host application already makes;
//! a plain blocking I/O thread is much safer to be a guest in someone
//! else's process with.
//!
//! Was a named pipe originally; switched to TCP after an intermittent,
//! unreproducible hang on writes after the first message (see
//! `shared::ENGINE_IPC_PORT`'s doc comment for why).

use shared::{EngineToHook, HookToEngine, ENGINE_IPC_PORT};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::windows::io::AsRawSocket;
use std::sync::Mutex;
use std::time::Duration;

pub struct EngineConnection {
    write_half: Mutex<TcpStream>,
}

impl EngineConnection {
    pub fn send(&self, msg: &HookToEngine) -> std::io::Result<()> {
        let payload = serde_json::to_vec(msg).map_err(std::io::Error::other)?;
        let len = (payload.len() as u32).to_le_bytes();
        let mut guard = self.write_half.lock().unwrap();
        guard.write_all(&len)?;
        guard.write_all(&payload)?;
        Ok(())
    }
}

/// Connects to the engine's shared loopback listener, retrying briefly
/// since there's an inherent small race between `inject()` returning and
/// this DLL's thread getting scheduled relative to the engine's own
/// startup if the two happen close together.
pub fn connect(pid: u32) -> std::io::Result<EngineConnection> {
    let mut last_err = None;
    for _ in 0..50 {
        match TcpStream::connect(("127.0.0.1", ENGINE_IPC_PORT)) {
            Ok(stream) => {
                let write_stream = stream.try_clone()?;
                // Exempt both handles (the clone can get a different raw
                // handle value than the original) from capture *before*
                // anything is sent on them — see hooks::EXEMPT_SOCKETS for
                // why this matters (self-deadlock otherwise, once Winsock
                // hooks are installed).
                crate::hooks::register_exempt_socket(stream.as_raw_socket() as usize);
                crate::hooks::register_exempt_socket(write_stream.as_raw_socket() as usize);
                let conn = EngineConnection { write_half: Mutex::new(write_stream) };
                conn.send(&HookToEngine::Hello {
                    process_id: pid,
                    process_name: current_process_name(),
                    protocol: shared::PROTOCOL_VERSION,
                })?;
                spawn_reader(stream);
                return Ok(conn);
            }
            Err(e) => last_err = Some(e),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(std::io::Error::other(format!(
        "could not connect to engine on 127.0.0.1:{ENGINE_IPC_PORT}: {last_err:?}"
    )))
}

fn spawn_reader(mut stream: TcpStream) {
    std::thread::spawn(move || loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).is_err() {
            break;
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        let mut payload = vec![0u8; len];
        if stream.read_exact(&mut payload).is_err() {
            break;
        }
        match serde_json::from_slice::<EngineToHook>(&payload) {
            Ok(msg) => crate::hooks::on_engine_message(msg),
            Err(_) => continue,
        }
    });
}

fn current_process_name() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "unknown".to_string())
}
