//! Shared state between the proxy's relay loop and the UI for held
//! (breakpointed) chunks. A chunk a rule marks `Intercept` doesn't get
//! forwarded immediately — it sits here, with a `oneshot` the relay loop
//! is `await`ing, until the Intercept tab resolves it with an edit/forward
//! or a drop. This is the piece that turns "observe traffic" into
//! "Burp-style edit before forward" (goal #2).

use shared::{DataEvent, InterceptDecision};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use tokio::sync::oneshot;

/// Hands out a fresh value for every newly-registered pending chunk —
/// the sole thing `PendingKey` actually relies on for uniqueness. The
/// other fields exist for readability/debugging, not collision-freedom:
/// `connection_seq` is keyed, upstream in hookcore, off whatever raw
/// pointer or handle a given hook happens to see (an `SSL*`, a `SOCKET`),
/// and those get freed and reused by the OS/library — OpenSSL freeing
/// and reallocating an `SSL*` at the exact same address for an unrelated
/// later connection, with no `SSL_free` hook to tell us it happened, was
/// found live: a later, genuinely different chunk silently inherited an
/// earlier one's stale edit-buffer content because both landed on the
/// same `(process_id, connection_seq, chunk_seq)` triple. A nonce that's
/// never reused, regardless of what upstream identifiers do, closes that
/// off at the only point it can be closed off without chasing every
/// possible source of handle reuse individually.
static NEXT_NONCE: AtomicU64 = AtomicU64::new(1);

pub fn next_nonce() -> u64 {
    NEXT_NONCE.fetch_add(1, Ordering::Relaxed)
}

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug)]
pub struct PendingKey {
    /// The actual uniqueness guarantee — see `next_nonce`.
    pub nonce: u64,
    /// Kept for readability/debugging; disambiguates sources whose own
    /// `connection_seq` numbering isn't globally unique on its own (the
    /// MITM proxy always reports `0`; two different hookcore-injected
    /// processes both start their own counter at `1`) — but `nonce`
    /// above, not this, is what actually prevents key collisions now.
    pub process_id: u32,
    pub connection_seq: u64,
    pub client_to_server: bool,
    pub chunk_seq: u64,
}

struct PendingChunk {
    event: DataEvent,
    responder: oneshot::Sender<InterceptDecision>,
}

#[derive(Default)]
pub struct InterceptState {
    pending: Mutex<HashMap<PendingKey, PendingChunk>>,
}

impl InterceptState {
    pub fn register(&self, key: PendingKey, event: DataEvent, responder: oneshot::Sender<InterceptDecision>) {
        self.pending.lock().unwrap().insert(key, PendingChunk { event, responder });
    }

    /// Called from the UI when the person clicks Forward (with possibly
    /// edited bytes) or Drop. Returns false if nothing was pending under
    /// that key (already resolved, or the connection died first).
    pub fn resolve(&self, key: &PendingKey, decision: InterceptDecision) -> bool {
        if let Some(chunk) = self.pending.lock().unwrap().remove(key) {
            let _ = chunk.responder.send(decision);
            true
        } else {
            false
        }
    }

    /// Drops a pending entry without sending a decision — used when the
    /// connection itself goes away (closed/errored) while a chunk was
    /// still waiting on a human. The relay task's own `await` on the
    /// paired receiver will then see a `RecvError` and can treat that as
    /// "connection gone, give up" rather than hanging forever.
    pub fn discard(&self, key: &PendingKey) {
        self.pending.lock().unwrap().remove(key);
    }

    /// Drops every pending entry for a given pid — called when a fresh
    /// `Hello` arrives from hookcore. A new `Hello` for a pid unambiguously
    /// means this is a brand-new injection, so anything still pending
    /// under that same pid is guaranteed orphaned: left behind by an
    /// earlier process that was killed (or just disconnected) while a
    /// chunk sat unresolved, with Windows later reusing the same pid
    /// value for this new process. Found by actually hitting it — a
    /// killed test process's stale pending chunk got silently reused for
    /// an unrelated later one that happened to land on the same
    /// `(pid, connection_seq, chunk_seq)` key.
    pub fn discard_for_process(&self, process_id: u32) {
        self.pending.lock().unwrap().retain(|key, _| key.process_id != process_id);
    }

    /// Drops every pending entry for one connection — called on
    /// `ConnectionClosed`. Without this, a chunk still sitting in the
    /// Intercept tab when its connection closes (human never got to
    /// Forward/Drop it before the process exited or the connection died)
    /// is orphaned forever: nothing else removes it until a *new* `Hello`
    /// happens to land on the exact same `process_id` (see
    /// `discard_for_process`), which never happens when the next test run
    /// gets a fresh PID. The stale chunk then stays fully rendered and
    /// editable, indistinguishable in the UI from a live one, even though
    /// editing it has no effect on anything. Found live: a held chunk from
    /// a finished quic-go stress test kept showing up as editable while an
    /// entirely new connection's real traffic flowed through separately.
    pub fn discard_for_connection(&self, process_id: u32, connection_seq: u64) {
        self.pending
            .lock()
            .unwrap()
            .retain(|key, _| !(key.process_id == process_id && key.connection_seq == connection_seq));
    }

    /// Sorted by `(process_id, connection_seq, chunk_seq)` — `chunk_seq`
    /// is a single counter shared across *both* directions of one
    /// connection (hookcore's `ConnectionTracker` hands it out per
    /// connection handle, not per direction), so ordering by it alone
    /// reproduces each connection's true wire-arrival order even with
    /// both directions interleaved.
    ///
    /// This matters for more than just a tidy list: a rule holding every
    /// chunk of a connection (e.g. the "Injected PID" rule) means several
    /// chunks of the *same* connection are commonly pending at once —
    /// without this, `self.pending`'s `HashMap` has no ordering
    /// guarantee at all, so the Intercept tab's natural top-to-bottom
    /// click order could resolve chunks out of their real sequence. For
    /// anything depending on byte-stream continuity across chunks (the
    /// HTTP/2 frame/HPACK decoder in particular), forwarding out of order
    /// is indistinguishable from real data corruption — found live: it
    /// produced cascading HPACK decode errors that looked exactly like a
    /// decoder bug until traced here.
    pub fn snapshot(&self) -> Vec<(PendingKey, DataEvent)> {
        let mut items: Vec<(PendingKey, DataEvent)> = self
            .pending
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (*k, v.event.clone()))
            .collect();
        items.sort_by_key(|(key, _)| (key.process_id, key.connection_seq, key.chunk_seq));
        items
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::ConnectionId;

    fn event(chunk_seq: u64) -> DataEvent {
        DataEvent {
            connection: ConnectionId {
                process_id: 1,
                process_name: "test.exe".into(),
                local_addr: "127.0.0.1:1".into(),
                remote_addr: "1.2.3.4:443".into(),
                remote_host: None,
                seq: 7,
            },
            source: shared::Source::BoringSsl,
            direction: shared::Direction::ClientToServer,
            bytes: vec![],
            chunk_seq,
            quic_impl: None,
            transport: Default::default(),
        }
    }

    fn key(chunk_seq: u64) -> PendingKey {
        PendingKey { nonce: next_nonce(), process_id: 1, connection_seq: 7, client_to_server: true, chunk_seq }
    }

    /// `HashMap` iteration order is unspecified — registering chunks in a
    /// scrambled order must not leak through to `snapshot()`'s output.
    /// This is the behavior that, before this fix, let the Intercept tab
    /// present (and a user forward) chunks out of their real wire order.
    #[test]
    fn snapshot_is_sorted_by_chunk_seq_regardless_of_registration_order() {
        let state = InterceptState::default();
        for chunk_seq in [4u64, 1, 3, 0, 2] {
            let (tx, _rx) = oneshot::channel();
            state.register(key(chunk_seq), event(chunk_seq), tx);
        }

        let snapshot = state.snapshot();
        let order: Vec<u64> = snapshot.iter().map(|(k, _)| k.chunk_seq).collect();
        assert_eq!(order, vec![0, 1, 2, 3, 4], "must come back in true arrival order, not HashMap order");
    }
}
