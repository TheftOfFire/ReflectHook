//! Synchronous decision-wait registry — the hookcore-side counterpart to
//! the engine's `intercept::InterceptState`, but std-only (no tokio inside
//! an injected DLL). A hook body that sends a `DataEvent` up to the engine
//! blocks the *target process's own thread* on a condvar here until the
//! engine's `ipc` reader thread delivers the matching `EngineToHook::
//! Decision` and wakes it.
//!
//! Blocking the target's thread is an unavoidable tradeoff of in-process
//! interception. We bound it with a timeout, so a slow or
//! wedged engine can't hang the target forever — fail open (forward
//! as-is) rather than fail closed (hang indefinitely), since hanging
//! someone else's process is a worse failure mode than occasionally
//! missing an edit.

use shared::InterceptDecision;
use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug)]
pub struct PendingKey {
    pub connection_seq: u64,
    pub chunk_seq: u64,
}

#[derive(Default)]
struct Slot {
    decision: Option<InterceptDecision>,
    /// Set by `hold()` when the engine's `EngineToHook::Hold` arrives —
    /// its way of saying "a human is actually looking at this one, don't
    /// give up at the short default timeout." See `wait_for_decision`.
    held: bool,
}

pub struct PendingRegistry {
    slots: Mutex<HashMap<PendingKey, Arc<(Mutex<Slot>, Condvar)>>>,
}

impl Default for PendingRegistry {
    fn default() -> Self {
        Self { slots: Mutex::new(HashMap::new()) }
    }
}

impl PendingRegistry {
    /// Registers a wait for `key`, then blocks the calling thread (the
    /// target application's own thread that's inside the hooked call)
    /// for up to `short_timeout` — long enough to hear back from a live,
    /// responsive engine, not long enough to meaningfully hang the target
    /// if the engine is down or unreachable.
    ///
    /// If an `EngineToHook::Hold` arrives within that window (meaning a
    /// rule actually matched Intercept and a human now needs to look at
    /// it), the wait extends to `held_timeout` instead — long enough for
    /// a real edit, still bounded so a human who walks away, or an engine
    /// that dies mid-review, doesn't hang the target forever either.
    ///
    /// On any timeout or failure the caller gets `None` and should fail
    /// open (forward the original bytes unedited) rather than block
    /// forever — same principle at both timeouts, just a different
    /// tolerance for how long "forever" is allowed to mean.
    pub fn wait_for_decision(
        &self,
        key: PendingKey,
        short_timeout: Duration,
        held_timeout: Duration,
    ) -> Option<InterceptDecision> {
        let slot = Arc::new((Mutex::new(Slot::default()), Condvar::new()));
        self.slots.lock().unwrap().insert(key, slot.clone());

        let (lock, cvar) = &*slot;
        let guard = lock.lock().unwrap();
        let (mut guard, _) = cvar
            .wait_timeout_while(guard, short_timeout, |s| s.decision.is_none() && !s.held)
            .unwrap();

        if guard.decision.is_none() && guard.held {
            let (guard2, _) = cvar
                .wait_timeout_while(guard, held_timeout, |s| s.decision.is_none())
                .unwrap();
            guard = guard2;
        }

        let decision = guard.decision.take();
        drop(guard);

        self.slots.lock().unwrap().remove(&key);
        decision
    }

    /// Called from the IPC reader thread when `EngineToHook::Hold`
    /// arrives — extends the wait past the short default. A no-op if the
    /// waiter already gave up and removed itself (the hold message
    /// arrived too late to matter, same race any timeout-bound protocol
    /// has).
    pub fn hold(&self, key: PendingKey) {
        if let Some(slot) = self.slots.lock().unwrap().get(&key).cloned() {
            let (lock, cvar) = &*slot;
            lock.lock().unwrap().held = true;
            cvar.notify_all();
        }
    }

    /// Called from the IPC reader thread when `EngineToHook::Decision`
    /// arrives. Wakes the matching waiter, if it hasn't already timed out
    /// and removed itself.
    pub fn resolve(&self, key: PendingKey, decision: InterceptDecision) {
        if let Some(slot) = self.slots.lock().unwrap().get(&key).cloned() {
            let (lock, cvar) = &*slot;
            lock.lock().unwrap().decision = Some(decision);
            cvar.notify_all();
        }
    }
}
