//! Maps whatever raw handle a given hook sees (a `SOCKET`, or another
//! library's own opaque context pointer) to our own stable
//! `connection_seq`, and hands out a per-connection, per-direction
//! `chunk_seq`. Needed because the engine side keys everything
//! (pending-intercept state, rules) off `(connection_seq, chunk_seq)`,
//! but the APIs we hook don't share a single identifier scheme across
//! every library.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

#[derive(Default)]
pub struct ConnectionTracker {
    next_seq: AtomicU64,
    by_handle: Mutex<HashMap<usize, Entry>>,
    /// `connection_seq -> (local_addr, remote_addr)`, resolved once per
    /// connection (see `hooks::resolve_and_cache_addr`) and reused for
    /// every subsequent event on it, including ones reported through an
    /// *aliased* handle (the STARTTLS case) — keyed by `connection_seq`
    /// specifically, not by handle, since `alias` can make several
    /// handles share one connection identity and there's only one real
    /// peer address for all of them.
    addrs: Mutex<HashMap<u64, (String, String)>>,
    /// `connection_seq -> remote hostname`, extracted from a raw TLS
    /// ClientHello's SNI extension (see `hooks::maybe_cache_sni`) --
    /// separate from `addrs` since it's optional (plenty of connections
    /// never show us a ClientHello: pure-plaintext apps, or a TLS
    /// connection where we only ever see the decrypted side) and
    /// resolved from a completely different signal.
    hosts: Mutex<HashMap<u64, String>>,
    /// `connection_seq`s whose underlying socket is a datagram (UDP)
    /// socket -- see `hooks::resolve_and_cache_addr` (`SO_TYPE` check)
    /// and `hooks::cache_addr_str` (always UDP). Reported to the engine
    /// as `DataEvent::transport`, which only the pcapng recorder reads.
    udp: Mutex<std::collections::HashSet<u64>>,
}

struct Entry {
    connection_seq: u64,
    next_chunk_seq: u64,
}

/// Returned alongside a freshly-assigned `(connection_seq, chunk_seq)` —
/// the caller must hold this until the chunk has actually been handed to
/// `hooks::capture_and_maybe_edit`/`report_only` (which drop it right
/// after the chunk is irreversibly on its way to the engine, *before*
/// blocking on a decision). Assigning `chunk_seq` and actually
/// transmitting it used to be two separate, unlocked steps with an
/// arbitrary scheduling gap in between — harmless for one thread at a
/// time, but BoringSSL's record layer fully supports a reader thread and
/// a writer thread both live on the same `SSL*` at once (real
/// multiplexed HTTP/2 traffic routinely has both happening together: one
/// stream's response being read while another stream's request is being
/// written on the same connection), and `chunk_seq` is a single counter
/// shared across *both* directions of a connection by design (so sorting
/// by it alone reproduces true wire order — see `intercept.rs`). Without
/// this guard, two such threads could get chunk_seq values in the right
/// order but reach `engine.send` in the wrong one: chunk_seq stays
/// correctly monotonic while the engine actually *receives* them out of
/// order, permanently desyncing the HTTP/2 decoder's HPACK state from
/// that point on — found live, after the Intercept tab's own forwarding
/// order was already fixed and the exact same "mostly garbled, headers
/// parse fine" symptom persisted regardless. Deliberately one process-wide
/// lock, not one per connection — simpler, and correctness here matters
/// far more than the throughput it costs on what's fundamentally a
/// debugging tool.
pub struct OrderGuard<'a>(#[allow(dead_code)] MutexGuard<'a, HashMap<usize, Entry>>);

impl ConnectionTracker {
    /// Looks up (or assigns, on first sight) the `connection_seq` for a
    /// given raw handle value, and hands out the next `chunk_seq` for it.
    /// `handle` is whatever the caller's hook naturally has — a `SOCKET`
    /// cast to `usize`, or another library's own opaque context handle's
    /// pointer value. Those handle spaces never collide in practice
    /// (one's a kernel handle table index, the other's a heap/stack
    /// address), so sharing
    /// one map is fine rather than needing a per-API-family tracker.
    ///
    /// See `OrderGuard`'s own doc comment for why this also hands back a
    /// lock the caller must keep held until the chunk is actually sent.
    pub fn next(&self, handle: usize) -> (u64, u64, OrderGuard<'_>) {
        let mut map = self.by_handle.lock().unwrap();
        let (connection_seq, chunk_seq) = {
            let entry = map.entry(handle).or_insert_with(|| Entry {
                connection_seq: self.next_seq.fetch_add(1, Ordering::Relaxed) + 1,
                next_chunk_seq: 0,
            });
            let chunk_seq = entry.next_chunk_seq;
            entry.next_chunk_seq += 1;
            (entry.connection_seq, chunk_seq)
        };
        (connection_seq, chunk_seq, OrderGuard(map))
    }

    /// Drops tracking for a handle once it's known closed (e.g.
    /// `closesocket`), so a future, unrelated reuse of the same numeric
    /// handle value doesn't inherit a stale connection identity. Returns
    /// the `connection_seq` that was being tracked, if any, so a close
    /// hook can report *which* connection ended without needing to mint a
    /// brand new one (via `next`) just to immediately discard it.
    pub fn forget(&self, handle: usize) -> Option<u64> {
        self.by_handle.lock().unwrap().remove(&handle).map(|e| e.connection_seq)
    }

    /// Makes `new_handle` resolve to the *same* connection identity as
    /// `existing_handle`, continuing its `next_chunk_seq` counter, when
    /// `existing_handle` already has tracked history — the STARTTLS case:
    /// a TLS layer (OpenSSL's `SSL*`, say) discovering it's wrapping a
    /// raw socket that already captured real plaintext commands (the
    /// pre-upgrade negotiation) before the handshake began. Returns
    /// `false` and does nothing if `existing_handle` has no history yet
    /// (the ordinary direct-TLS case — a plain TLS handshake's own
    /// bytes never go through a hooked capture point before `SSL_connect`
    /// is called, so there's nothing to merge with; `new_handle` gets its
    /// own fresh identity from a later `next` call, same as always), or
    /// if `new_handle` is already tracked (never clobbers existing
    /// history — e.g. a second call for an `SSL*` already resolved).
    ///
    /// Callers that alias a handle this way must also stop calling `next`
    /// for `existing_handle` afterward (e.g. by consulting
    /// `hooks::is_tls_wrapped_socket`) — the two entries' `next_chunk_seq`
    /// counters are independent copies from this point on, not a shared
    /// counter, so both staying live would mint colliding `chunk_seq`
    /// values for what's meant to be one connection's single counter.
    pub fn alias(&self, new_handle: usize, existing_handle: usize) -> bool {
        let mut map = self.by_handle.lock().unwrap();
        if map.contains_key(&new_handle) {
            return true;
        }
        let Some(existing) = map.get(&existing_handle) else {
            return false;
        };
        let entry = Entry { connection_seq: existing.connection_seq, next_chunk_seq: existing.next_chunk_seq };
        map.insert(new_handle, entry);
        true
    }

    /// Whether `connection_seq` already has a cached address — the cheap
    /// check `hooks::resolve_and_cache_addr` makes before doing any real
    /// syscalls, so it's safe to call from every hook body on every
    /// chunk rather than just the first.
    pub fn has_addr(&self, connection_seq: u64) -> bool {
        self.addrs.lock().unwrap().contains_key(&connection_seq)
    }

    /// Caches `connection_seq`'s real local/remote address strings
    /// (`"ip:port"`, or `"[ip]:port"` for IPv6 — `std::net::SocketAddr`'s
    /// own `Display` format, which is also exactly what `rules.rs`'
    /// `Matcher::PortEquals` already expects, confirmed against the MITM
    /// proxy path's own format). Never overwrites an existing entry —
    /// the first real resolution wins, same "once per connection"
    /// contract `has_addr` documents.
    pub fn set_addr(&self, connection_seq: u64, local_addr: String, remote_addr: String) {
        self.addrs.lock().unwrap().entry(connection_seq).or_insert((local_addr, remote_addr));
    }

    /// The cached `(local_addr, remote_addr)` for `connection_seq`, if
    /// resolved — `("", "")` (via `Default`) otherwise, same as before
    /// this cache existed, for any connection whose underlying handle
    /// type isn't socket-resolvable.
    pub fn addr(&self, connection_seq: u64) -> (String, String) {
        self.addrs.lock().unwrap().get(&connection_seq).cloned().unwrap_or_default()
    }

    pub fn mark_udp(&self, connection_seq: u64) {
        self.udp.lock().unwrap().insert(connection_seq);
    }

    pub fn is_udp(&self, connection_seq: u64) -> bool {
        self.udp.lock().unwrap().contains(&connection_seq)
    }

    /// Whether `connection_seq` already has a cached hostname — the
    /// cheap check `hooks::maybe_cache_sni` makes before attempting to
    /// parse anything, so it's safe to call on every `PlainSocket`
    /// chunk rather than just ones that look promising.
    pub fn has_host(&self, connection_seq: u64) -> bool {
        self.hosts.lock().unwrap().contains_key(&connection_seq)
    }

    /// Caches `connection_seq`'s real remote hostname, extracted from a
    /// ClientHello's SNI. Never overwrites an existing entry, same
    /// "first resolution wins" contract as `set_addr`.
    pub fn set_host(&self, connection_seq: u64, host: String) {
        self.hosts.lock().unwrap().entry(connection_seq).or_insert(host);
    }

    /// The cached hostname for `connection_seq`, if a ClientHello's SNI
    /// was ever seen and parsed for it.
    pub fn host(&self, connection_seq: u64) -> Option<String> {
        self.hosts.lock().unwrap().get(&connection_seq).cloned()
    }
}
