//! Loopback TCP IPC with injected `hookcore` instances. One shared
//! listener (see `shared::ENGINE_IPC_PORT`) rather than one named pipe
//! per target process — every hookcore instance connects to the same
//! port and identifies itself via its `Hello` message's `process_id`.
//! Framing is a simple u32-little-endian length prefix followed by a
//! JSON-encoded message — not the fastest wire format available, but
//! trivial to debug by eye while this is still being built, and messages
//! here are small and infrequent relative to the actual data they
//! describe.
//!
//! This replaced a per-pid named-pipe transport that produced an
//! intermittent, unreproducible hang on writes after the first message
//! (see `shared::ENGINE_IPC_PORT`'s doc comment). One side benefit of the
//! switch: the old design required starting a pipe server *before*
//! injecting (name had to match the target pid), which was fragile to
//! get the ordering right; a single always-on listener removes that
//! constraint entirely.
//!
//! Each accepted connection's write half is kept (behind an `Arc<Mutex<>>`
//! for sequential access) in `HookSenders`, keyed by the pid it reports
//! in its `Hello` — this is what lets the engine route an
//! `EngineToHook::Decision`/`Hold` back to the *specific* hookcore
//! instance whose hook call is blocked waiting on it, rather than
//! broadcasting (which would be wrong: each injected process's own
//! `connection_seq` numbering starts from scratch, so two different
//! processes' chunks can carry the same `(connection_seq, chunk_seq)`).

use anyhow::Result;
use shared::{EngineToHook, HookToEngine, ENGINE_IPC_PORT};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// How to reach a specific connected hookcore instance's write half,
/// keyed by the pid it reported in its `Hello`.
pub type HookSenders = Arc<Mutex<HashMap<u32, Arc<tokio::sync::Mutex<OwnedWriteHalf>>>>>;

pub fn new_hook_senders() -> HookSenders {
    Arc::new(Mutex::new(HashMap::new()))
}

/// Starts the shared listener once and accepts connections for the
/// lifetime of the engine. Every decoded `HookToEngine` message from any
/// connected hookcore instance is forwarded up through `tx`; each
/// connection's write half is registered into `senders` once its `Hello`
/// reveals which pid it belongs to, and removed again when it
/// disconnects. Call once at startup (or lazily before the first
/// injection) rather than per-pid.
pub async fn spawn_listener(tx: mpsc::Sender<HookToEngine>, senders: HookSenders) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", ENGINE_IPC_PORT)).await?;
    tokio::spawn(async move {
        loop {
            let (stream, _peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => continue,
            };
            let tx = tx.clone();
            let senders = senders.clone();
            tokio::spawn(async move {
                let (mut read_half, write_half) = stream.into_split();
                let write_half = Arc::new(tokio::sync::Mutex::new(write_half));
                let mut pid: Option<u32> = None;

                loop {
                    let mut len_buf = [0u8; 4];
                    if read_half.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u32::from_le_bytes(len_buf) as usize;
                    let mut payload = vec![0u8; len];
                    if read_half.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    match serde_json::from_slice::<HookToEngine>(&payload) {
                        Ok(msg) => {
                            if let HookToEngine::Hello { process_id, .. } = &msg {
                                pid = Some(*process_id);
                                senders.lock().unwrap().insert(*process_id, write_half.clone());
                            }
                            if tx.send(msg).await.is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx
                                .send(HookToEngine::Diagnostic {
                                    message: format!("malformed message from a hookcore instance: {e}"),
                                })
                                .await;
                        }
                    }
                }

                if let Some(pid) = pid {
                    senders.lock().unwrap().remove(&pid);
                }
            });
        }
    });
    Ok(())
}

/// Sends `msg` down to the specific hookcore instance identified by
/// `pid`, if it's still connected. A no-op (not an error) when it isn't —
/// that just means the chunk's own hook call will fall back to its own
/// timeout-bound fail-open behavior, same as if this message had been
/// lost in transit.
pub async fn send_decision(senders: &HookSenders, pid: u32, msg: EngineToHook) {
    let Some(half) = senders.lock().unwrap().get(&pid).cloned() else {
        return;
    };
    let mut guard = half.lock().await;
    let _ = write_frame(&mut *guard, &msg).await;
}

/// Sends `msg` to every currently-connected hookcore instance — unlike
/// `send_decision`, which targets one specific pid's blocked hook call,
/// this is for messages every instance needs to know about regardless of
/// which process it's injected into (so far, just `SyncRules`).
pub async fn broadcast(senders: &HookSenders, msg: EngineToHook) {
    let halves: Vec<_> = senders.lock().unwrap().values().cloned().collect();
    for half in halves {
        let mut guard = half.lock().await;
        let _ = write_frame(&mut *guard, &msg).await;
    }
}

async fn write_frame(write_half: &mut (impl AsyncWriteExt + Unpin), msg: &EngineToHook) -> Result<()> {
    let payload = serde_json::to_vec(msg)?;
    let len = (payload.len() as u32).to_le_bytes();
    write_half.write_all(&len).await?;
    write_half.write_all(&payload).await?;
    Ok(())
}
