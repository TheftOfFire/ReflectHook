package reflecthook.agent;

import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Synchronous decision-wait registry -- the Java-agent counterpart to
 * {@code crates/hookcore/src/pending.rs}. A hook body that reports a
 * chunk blocks the *target process's own thread* here until the engine's
 * {@code Decision} arrives (relayed in by {@link IpcClient}'s reader
 * thread), the same two-stage timeout shape as the native side: a short
 * default wait, extended to a long one only if the engine confirms
 * (via {@code Hold}) that a human is actually looking at this chunk in
 * the Intercept tab. Fails open (returns {@code null}) on any timeout --
 * hanging someone else's process indefinitely because the engine is
 * slow, busy, or not running is a worse failure mode than occasionally
 * missing an edit window, same reasoning the Rust side documents.
 */
final class PendingRegistry {
    // "Is anyone even home" timeout -- mirrors hookcore's DECISION_TIMEOUT.
    // A rule that doesn't match Intercept is answered almost instantly
    // (the engine replies the moment it evaluates the rule), so this
    // bound is only ever actually hit when the engine is unreachable.
    private static final long DECISION_TIMEOUT_MS = 2000;
    // Mirrors hookcore's HELD_TIMEOUT -- generous enough for a real
    // human edit, still bounded.
    private static final long HELD_TIMEOUT_MS = 600_000;

    record Key(long connectionSeq, long chunkSeq) {}

    private static final class Slot {
        final CompletableFuture<Decision> future = new CompletableFuture<>();
        volatile boolean held = false;
    }

    private final Map<Key, Slot> slots = new ConcurrentHashMap<>();

    /** Blocks up to the short timeout, then (if the engine sent a
     * {@code Hold} for this key in the meantime) up to the long one.
     * Returns {@code null} on any timeout/failure -- the caller should
     * treat that as "forward the original, unedited data." */
    Decision waitForDecision(Key key) {
        Slot slot = new Slot();
        slots.put(key, slot);
        try {
            try {
                return slot.future.get(DECISION_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            } catch (TimeoutException e) {
                if (!slot.held) return null;
                return slot.future.get(HELD_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            }
        } catch (TimeoutException | InterruptedException | ExecutionException e) {
            return null;
        } finally {
            slots.remove(key);
        }
    }

    /** Called from {@link IpcClient}'s reader thread when the engine's
     * {@code Hold} arrives -- extends the wait past the short default. A
     * no-op if the waiter already gave up (same race the Rust side's own
     * doc comment accepts). */
    void hold(Key key) {
        Slot s = slots.get(key);
        if (s != null) s.held = true;
    }

    /** Called from {@link IpcClient}'s reader thread when the engine's
     * {@code Decision} arrives. Wakes the matching waiter, if any. */
    void resolve(Key key, Decision decision) {
        Slot s = slots.get(key);
        if (s != null) s.future.complete(decision);
    }
}
