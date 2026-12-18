//! Types shared between the `engine` (GUI + CA + MITM proxy) and `hookcore`
//! (the DLL injected into target processes). Nothing here does any work —
//! it's just the vocabulary both sides agree on, so the wire format is
//! defined in exactly one place.

use serde::{Deserialize, Serialize};

/// Which data path a captured/intercepted chunk of bytes came through.
///
/// Made explicit so the UI/rules engine can filter and the user can
/// tell at a glance whether they're looking at real ciphertext-adjacent
/// plaintext (from an in-process hook) or at bytes we terminated ourselves
/// (from the MITM proxy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    /// Plain, unencrypted socket I/O — send/recv/WSASend/WSARecv and
    /// their UDP counterparts sendto/recvfrom/WSASendTo/WSARecvFrom.
    PlainSocket,
    /// Plaintext captured at an OpenSSL-compatible seam (SSL_read/SSL_write).
    OpenSsl,
    /// Plaintext captured at BoringSSL's public `SSL_read`/`SSL_write`
    /// seam, inside a Chromium-based app's NetworkService process —
    /// Electron (`electron_aead.rs`) hooks this pair of functions, one
    /// build-specific RVA table per build.
    BoringSsl,
    /// A decrypted/to-be-encrypted QUIC packet *payload*, captured at
    /// `quic::AeadBase{De,En}crypter::{Decrypt,Encrypt}Packet` inside a
    /// Chromium-based app (`quic_aead.rs`) — QUIC's own packet-protection
    /// layer, which `BoringSsl`'s `SSL_read`/`SSL_write` hook never sees
    /// (QUIC/HTTP-3 traffic never goes through BoringSSL's TLS record
    /// layer at all). Unlike `BoringSsl`'s bytes, this is QUIC frame
    /// encoding (STREAM frames wrapping QPACK-compressed HTTP/3 headers),
    /// not HTTP bytes — shown/edited only as raw bytes until a QUIC-aware
    /// framing layer exists.
    Quic,
    /// Plaintext obtained by terminating TLS ourselves via the local MITM proxy.
    MitmProxy,
    /// Plaintext captured at JSSE's plaintext application-data boundary
    /// (`sun.security.ssl.SSLSocketImpl$AppInputStream`/`$AppOutputStream`'s
    /// `read`/`write`) by `java-agent`, the one non-`hookcore` source in
    /// this enum — a `java.lang.instrument` agent instruments JVM
    /// bytecode instead of a native DLL inline-hooking a C ABI function,
    /// since JSSE (the JDK's default TLS stack) is JIT-compiled Java, not
    /// a library with stable native exports. Confirmed live 2026-11-05
    /// against a real JDK 21 `SSLSocket`, same "hook at the plaintext
    /// boundary" philosophy every other source here already uses.
    Jsse,
    /// Plaintext captured at Conscrypt's plaintext application-data
    /// boundary (`org.conscrypt.ConscryptEngineSocket$SSLInputStream`/
    /// `$SSLOutputStream`'s `read`/`write`, and `org.conscrypt.
    /// ConscryptEngine`'s `wrap`/`unwrap` for the NIO path) — a genuinely
    /// different TLS implementation from `Jsse` (Conscrypt is backed by a
    /// bundled, statically-linked BoringSSL via JNI, not JSSE's own pure-
    /// Java stack), reached via the same `java-agent` bytecode-
    /// instrumentation mechanism as `Jsse`, not native hookcore injection
    /// — a distinct (implementation, mechanism) pair from either `Jsse`
    /// or `BoringSsl`, confirmed live 2026-11-06 via reflection against
    /// the real `conscrypt-openjdk-uber` artifact: its real classes
    /// declare byte-for-byte identical `wrap`/`unwrap` method descriptors
    /// to `sun.security.ssl.SSLEngineImpl`'s, and its stream classes the
    /// same `read`/`write`/`this$0` shape as JSSE's own.
    Conscrypt,
    /// Plaintext captured at `rustls::record_layer::RecordLayer::decrypt_incoming`
    /// (response direction only so far — see `hookcore::rustls`'s module
    /// doc for why the request/encrypt side isn't covered yet) inside a
    /// process that statically links rustls — there's no dynamic export
    /// to hook for a pure-Rust TLS stack, so this is located the same
    /// byte-signature-scanning way `staticssl.rs` finds a statically-
    /// linked OpenSSL, not via `GetProcAddress`.
    Rustls,
    /// Plaintext captured at Go's `crypto/tls.(*halfConn).decrypt`/
    /// `encrypt` -- cipher-agnostic record-layer functions, architecturally
    /// identical in role to `Rustls`'s own anchor, but located and called
    /// through a genuinely different mechanism: Go's own register-based
    /// `ABIInternal` calling convention (not any C-family convention),
    /// requiring a hand-written naked-function trampoline plus a
    /// `runtime.asmcgocall`-style systemstack switch before any normal
    /// Rust code can safely run (Go goroutine stacks are small, growable,
    /// and relocatable -- see `hookcore::go_tls`'s own module doc for the
    /// full derivation). Confirmed live 2026-11-16.
    GoTls,
    /// Plaintext captured at `io.netty.internal.tcnative.SSL`'s JNI-level
    /// `writeToSSL`/`readFromSSL` native methods -- Netty's own native
    /// netty-tcnative/BoringSSL TLS path (`SslProvider.OPENSSL`), a
    /// genuinely different (implementation, mechanism) pair from `Jsse`/
    /// `Conscrypt`: a real native DLL hook via `hookcore::netty_tcnative`,
    /// not `java-agent`'s bytecode instrumentation, located via a JNI-
    /// string-table walk since neither function is a DLL export (both
    /// are registered dynamically via `RegisterNatives`). Confirmed live
    /// 2026-11-27 against a real `netty-tcnative-boringssl-static`
    /// 2.0.71.Final fixture.
    NettyTcnative,
    /// Plaintext captured at Mozilla NSS's own public NSPR I/O seam
    /// (`PR_Read`/`PR_Write` on a `PRFileDesc*` that `SSL_ImportFD`
    /// handed back) -- Firefox's TLS stack, a genuinely different (from
    /// scratch, not OpenSSL-derived) implementation from every other
    /// `Source` variant: a real native DLL hook via `hookcore::nss`,
    /// found entirely via `nss3.dll`'s own export table, no byte-
    /// signature RE needed.
    Nss,
    /// Plaintext captured at `libcurl.rs`'s `gcm_cipher_update` fallback
    /// -- the one TLS seam in this whole project with a genuinely fixed
    /// output capacity and no return-value channel to report a changed
    /// length through (see that hook's own doc comment for the full
    /// derivation and the live testing that found this out the hard
    /// way). Deliberately a SEPARATE variant from `OpenSsl`, even though
    /// it's still libcurl/LibreSSL and still decrypted HTTP bytes --
    /// every other `OpenSsl`-sourced boundary in this project (the
    /// primary libcurl hook on every other curl build, Python, Node,
    /// Electron's `SSL_read`, ...) supports real growth, and the UI
    /// needs a reliable way to tell this one capacity-limited exception
    /// apart from all of them (same reason `Quic` is its own variant
    /// rather than folding into `BoringSsl`). Same-length and shrinking
    /// edits apply in full (confirmed live); the UI blocks growth
    /// outright for this source rather than silently truncating it --
    /// a successful-looking `Forward` that quietly delivered truncated
    /// bytes would be a worse outcome than a clear block.
    OpenSslGcmRecord,
    /// Plaintext captured at mbedTLS's public `mbedtls_ssl_write`/
    /// `mbedtls_ssl_read` API (`hookcore::mbedtls`) -- a genuinely
    /// different, from-scratch TLS implementation from `OpenSsl`,
    /// located the same statically-linked-main-module byte-signature
    /// way `libcurl.rs`'s own statically-linked LibreSSL is (mbedTLS is
    /// designed to be embedded and almost never ships as a separate
    /// DLL). See that module's own doc comment: discovery was against
    /// this project's own fixture (`testapps/mbedtls-echo-client`), not
    /// yet a real-world app, so the byte signature is pinned to that
    /// one build specifically -- unlike most other sources here, there
    /// is no single canonical real-world mbedTLS Windows build to
    /// target, since every consuming app compiles its own copy.
    MbedTls,
    /// Plaintext captured at wolfSSL's public `wolfSSL_write`/
    /// `wolfSSL_read` API (`hookcore::wolfssl`) -- same shape of gap as
    /// `MbedTls`: a from-scratch, almost-always-statically-linked TLS
    /// implementation with no single canonical real-world Windows
    /// build to target (confirmed live: wolfSSL's own GitHub releases
    /// ship only source tarballs, no prebuilt binaries at all). See
    /// that module's own doc comment: discovery was against this
    /// project's own fixture (`testapps/wolfssl-echo-client`), not yet
    /// a real-world app, same caveat `MbedTls` already carries.
    WolfSsl,
    /// Plaintext captured at either of BouncyCastle's two real hook
    /// points by `java-agent` -- both share this one variant since both
    /// are the SAME underlying crypto implementation, just reached
    /// through different API surfaces (same "`Source` tags the
    /// implementation, not the embedding framework/API surface"
    /// convention `BoringSsl` already uses across Electron/CEF/
    /// uWebSockets.js):
    /// - BC's own native TLS API (`org.bouncycastle.tls.TlsInputStream`/
    ///   `TlsOutputStream`'s `read`/`write`) -- an app that calls BC's own
    ///   `TlsClientProtocol`/`TlsServerProtocol` classes directly,
    ///   bypassing `javax.net.ssl` entirely. Confirmed live 2026-12-06 via
    ///   `javap` against the real `bctls-jdk18on` jar and a new PSK-based
    ///   fixture (`testapps/bouncycastle-echo`) built specifically because
    ///   BC's own API takes plain streams, not a `Socket` convenience
    ///   constructor -- `Hook::socketOfBc` resolves connection identity by
    ///   chaining through BC's own internal `TlsProtocol`/`RecordStream`
    ///   fields down to the real underlying `Socket` for this case.
    /// - BCJSSE, BC's own JSSE *provider* (`SSLContext.getInstance("TLS",
    ///   "BCJSSE")`, still going through the standard `javax.net.ssl`
    ///   surface) -- confirmed live 2026-12-06, same session, via
    ///   `ProvSSLSocketDirect`/`ProvSSLSocketWrap`'s own nested
    ///   `$AppDataInput`/`$AppDataOutput` pairs (two concrete classes, not
    ///   one -- BCJSSE picks between them depending on whether the app
    ///   connects from scratch or layers TLS onto an already-connected
    ///   `Socket`) plus `ProvSSLEngine` for the NIO path. An earlier draft
    ///   of this comment assumed BCJSSE would "just work" via the existing
    ///   `Jsse` hook, the way Conscrypt does NOT; that assumption was
    ///   corrected (flagged as unverified) before being built, and then
    ///   built properly: BCJSSE needed its own dedicated class names, same
    ///   shape of work Conscrypt's own addition took, confirming the
    ///   correction was right. For THIS case specifically, `Hook::socketOfBc`
    ///   resolves identity via the plain `this$0`/field-type-scan fallback
    ///   every other `java-agent` source already uses directly (BCJSSE's
    ///   nested classes' `this$0` field IS a `Socket`, unlike BC-native's).
    ///
    /// A third (implementation, mechanism) pair of pairs alongside
    /// `Jsse`/`Conscrypt` -- same java-agent bytecode-instrumentation
    /// mechanism, a third from-scratch pure-Java TLS implementation.
    Bc,
    /// Plaintext captured at GnuTLS's public `gnutls_record_send`/
    /// `gnutls_record_recv` API (`hookcore::gnutls`) -- a genuinely
    /// different, from-scratch TLS implementation from every other
    /// variant here, but resolved the same dynamic-DLL-export way
    /// `openssl.rs`/`nss.rs` are, not `MbedTls`/`WolfSsl`'s byte-
    /// signature scan: confirmed via a direct PE export-table scan
    /// against MSYS2's own `libgnutls-30.dll`, and confirmed against a
    /// real-world consumer (MSYS2's own `wget.exe`, which dynamically
    /// links it directly) rather than only a from-scratch fixture.
    GnuTls,
    /// A genuinely different CATEGORY from every other variant above,
    /// not just a different implementation: every other `Source` hooks
    /// a TRANSPORT-layer plaintext boundary (TLS/QUIC encrypt-decrypt),
    /// capturing bytes that are *about to be* or *were just*
    /// encrypted/decrypted. `Protobuf` instead hooks an
    /// APPLICATION-layer serialization boundary --
    /// `google::protobuf::MessageLite::SerializeToArray`/
    /// `ParseFromArray` (`hookcore::protobuf`) -- independent of
    /// whatever transport (if any) carries the resulting bytes
    /// afterward. Captured content is raw protobuf wire-format bytes
    /// (tag/varint-length/value), not HTTP or any other framing.
    /// Confirmed live 2026-12-10 against this project's own fixture
    /// (`testapps/protobuf-echo-fixture`, built from real upstream
    /// protobuf source) -- no real-world Windows app target identified
    /// yet (most apps statically link protobuf, same "no single
    /// canonical build" shape as `MbedTls`/`WolfSsl`).
    ///
    /// The two hook points have an asymmetric capability shape, same
    /// spirit as `OpenSslGcmRecord`'s own capacity-limited exception:
    /// `SerializeToArray` writes into a FIXED caller-sized buffer (the
    /// real call runs first, then this hook edits the resulting output
    /// bytes in place) -- growth is declined, shrink needs padding,
    /// same policy shape as every `seal`-style encrypt hook elsewhere
    /// in this project. `ParseFromArray` takes an input pointer+length
    /// this hook fully owns before calling through (edit, then call
    /// the real function with our own buffer and length) -- growth AND
    /// shrink both apply cleanly, since nothing downstream constrains
    /// the size the way a pre-sized output buffer does.
    Protobuf,
}

/// Which underlying QUIC crypto library produced a `Source::Quic` chunk.
/// `Source::Quic` itself is DELIBERATELY shared across every QUIC
/// implementation this project hooks (`quic_aead.rs`, `rustls_quic.rs`,
/// `quic_go.rs`, `ngtcp2.rs`, `neqo.rs`) -- QUIC's own wire format is
/// protocol-standardized, not implementation-specific, so the engine's
/// shared QUIC frame decoder works the same regardless of which library
/// is underneath, and that sharing is intentional, not an oversight to
/// "fix" by giving each one its own `Source` variant.
///
/// This field exists ONLY for the one case that genuinely needs to tell
/// them apart anyway: a per-implementation UI safety lock. Added
/// 2026-12-08 after discovering (live, against `ngtcp2.rs`'s own test
/// fixture) that an edit changing a decrypted/to-be-encrypted chunk's
/// length can desync a LATER, separately-encrypted QUIC packet's own
/// already-committed stream byte-offset (e.g. a stream-closing frame a
/// server already computed and sent before the edit ever happened) --
/// a real, confirmed, currently-unavoidable protocol-level conflict
/// hookcore has no visibility into or ability to retroactively correct,
/// since it only ever sees one packet at a time. `rustls_quic.rs`/
/// `quic_go.rs`/`quic_aead.rs` have their own, separately-confirmed-safe
/// growth/shrink track record against real apps and are NOT affected by
/// this new lock -- only the two newest, least-tested implementations
/// report this field at all. `None` for every other `Source::Quic`
/// chunk and for every non-QUIC source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuicImpl {
    /// `hookcore::ngtcp2` -- curl's HTTP/3 transport.
    Ngtcp2,
    /// `hookcore::neqo` -- Firefox's native HTTP/3 transport.
    Neqo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    /// Local process -> remote server.
    ClientToServer,
    /// Remote server -> local process.
    ServerToClient,
}

/// One connection's identity, as far as the engine is concerned. For hook
/// sources this is the hooked process's view of its peer; for the MITM
/// proxy source this is the real socketpair the proxy owns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionId {
    pub process_id: u32,
    pub process_name: String,
    pub local_addr: String,
    pub remote_addr: String,
    pub remote_host: Option<String>,
    /// Monotonic per-connection id, unique within one engine run.
    pub seq: u64,
}

/// A chunk of data flowing on a connection, as reported up from whichever
/// hook/proxy saw it. This is the thing the Rules engine matches against
/// and the thing the Interceptor UI edits before it's released.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataEvent {
    pub connection: ConnectionId,
    pub source: Source,
    pub direction: Direction,
    pub bytes: Vec<u8>,
    /// Monotonic per-connection sequence number for this chunk, so the UI
    /// can order/reassemble even if messages arrive out of order over IPC.
    pub chunk_seq: u64,
    /// See `QuicImpl`'s own doc comment. `#[serde(default)]` so this
    /// stays wire-compatible with any `Source::Quic` sender that never
    /// sets it (every one except `ngtcp2.rs`/`neqo.rs`).
    #[serde(default)]
    pub quic_impl: Option<QuicImpl>,
    /// Whether the socket underneath this chunk is a TCP stream or UDP
    /// datagrams. The engine never needed this before; the pcapng
    /// recorder (`engine::pcap`) does, since every packet it writes must
    /// be one or the other. `#[serde(default)]` (= `Tcp`) keeps every
    /// sender that never sets it wire-compatible.
    #[serde(default)]
    pub transport: Transport,
}

/// See `DataEvent::transport`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Transport {
    #[default]
    Tcp,
    Udp,
}

/// A rule the user has defined to decide which connections/data should stop
/// at the interceptor for manual edit vs. pass straight through.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub enabled: bool,
    pub description: String,
    pub matcher: Matcher,
    pub action: RuleAction,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Matcher {
    HostEquals(String),
    HostContains(String),
    PortEquals(u16),
    /// Server Name Indication, for deciding whether to MITM a given TLS
    /// connection before the handshake completes.
    SniEquals(String),
    ProcessNameEquals(String),
    /// Substring match on the process name (case-insensitive).
    ProcessNameContains(String),
    /// Substring match on the SNI / host name (case-insensitive).
    SniContains(String),
    /// Matches a connection's exact OS process ID. Mainly used as the
    /// building block for the "Injected PID" special rule (see
    /// `rules::INJECTED_PID_RULE_ID`), which keeps a growing `Any(...)`
    /// of these in sync with whatever's currently injected — but usable
    /// standalone too, for "just this one process, right now" rules.
    ProcessIdEquals(u32),
    /// Regex applied to the raw bytes of the chunk.
    ContentRegex(String),
    /// Which capture layer a chunk came from. Exists specifically so a
    /// rule can target decrypted application data (e.g. `OpenSsl`)
    /// without also catching the raw `PlainSocket` capture of the exact
    /// same traffic — found necessary live: a rule with no source filter
    /// intercepts a TLS connection's raw handshake bytes right alongside
    /// its application data, and holding handshake bytes for human
    /// review reliably breaks the handshake's own timeout before any
    /// application data ever gets exchanged.
    SourceEquals(Source),
    /// True exactly when the inner matcher is false ("does not match").
    Not(Box<Matcher>),
    All(Vec<Matcher>),
    Any(Vec<Matcher>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RuleAction {
    /// Let it through untouched.
    Forward,
    /// Stop at the interceptor and wait for the user to edit/approve/drop.
    Intercept,
    /// Drop silently (closes or resets the connection, depending on source).
    Drop,
}

/// Decision the engine sends back down for one intercepted chunk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InterceptDecision {
    Forward { bytes: Vec<u8> },
    Drop,
}

/// Messages a hookcore instance sends up to the engine over its IPC
/// connection (one named pipe per injected process).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HookToEngine {
    Hello {
        process_id: u32,
        process_name: String,
        /// `PROTOCOL_VERSION` of the hookcore that sent this; 0 when the
        /// DLL is older than the field.
        #[serde(default)]
        protocol: u32,
    },
    Data(DataEvent),
    ConnectionClosed(ConnectionId),
    /// hookcore couldn't find/hook a target it expected (e.g. SSL_read not
    /// found by export or signature scan) — surfaced as a diagnostic, not
    /// silently swallowed, per the "clear diagnostics" requirement.
    Diagnostic { message: String },
    /// The hooked process called `CreateProcessA`/`CreateProcessW` and it
    /// succeeded (used to auto-inject into child processes). hookcore has no injection
    /// capability of its own, so it just reports the new pid; the engine
    /// (which owns `inject()`) decides whether to chase it, per whatever
    /// the user has configured.
    ChildProcessSpawned { pid: u32 },
    /// Sent once, right after `hooks::install_all` returns (success or
    /// caught panic — either way, nothing more is going to attempt
    /// installing) — lets the UI show a "still working" indicator for
    /// everything that runs between connect and this message (the
    /// signature scans in particular: `staticssl.rs`'s Node checks are
    /// the slow part, dynamic export lookups are near-instant) instead
    /// of leaving a person guessing whether a long gap in Diagnostics
    /// means "still scanning" or "silently stuck."
    InstallComplete { process_id: u32 },
    /// A `BoringSsl`-sourced hook received an *edited* chunk back from
    /// the engine (via `EngineToHook::Decision`) that grew past the
    /// chunk's original size and reports here what it *actually* did
    /// with it — applied in full, fell back to the untouched original
    /// (`tls_seal_record`'s fixed output buffer rejecting the growth
    /// outright), or silently truncated the edit back down to the
    /// original length (`tls_open_record`, which only ever has room for
    /// shrink-or-equal). Carries the real, final bytes under the same
    /// `chunk_seq`.
    ///
    /// Sent for every growing edit on this source, success or not —
    /// never for a shrink-or-equal edit (every hook applies those
    /// exactly, always, no ambiguity to report) and never for any other
    /// source (every other hook either applies an edit exactly or grows
    /// its own buffer to fit it, so what the engine sends back is
    /// always, provably, what gets forwarded). The engine never pushes a
    /// growing `BoringSsl` edit to its own decoder/display optimistically
    /// — it waits for this message before feeding that chunk's bytes
    /// anywhere, precisely so the display can never show, and the
    /// decoder can never process, content that was never really sent.
    EditOutcome(DataEvent),
}

/// Messages the engine sends down to a hookcore instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EngineToHook {
    Decision { connection_seq: u64, chunk_seq: u64, decision: InterceptDecision },
    /// Sent the moment the engine decides a chunk matches an Intercept
    /// rule and is now waiting on a human — well within the hook's short
    /// default wait, so it knows to extend its patience to something a
    /// person can actually act on, rather than failing open a couple of
    /// seconds later while the chunk still just sits in the Intercept tab.
    Hold { connection_seq: u64, chunk_seq: u64 },
    /// Broadcast to every connected hookcore instance on connect and on
    /// every rule add/remove/toggle. Nothing on the hookcore side
    /// currently reads the contents — every hook still round-trips to
    /// the engine regardless and lets it apply the rules — so today this
    /// only matters to other already-connected engine-side consumers of
    /// the same broadcast, not to hookcore itself.
    SyncRules(Vec<Rule>),
}

/// Fixed loopback port every `hookcore` instance connects to. Originally
/// this was a per-pid named pipe, but that transport produced an
/// intermittent, unreproducible hang on writes after the first message
/// (found while debugging Phase 2 — root cause not fully pinned down,
/// suspected tokio/Windows IOCP interaction with split duplex named
/// pipes). Switched to loopback TCP instead: identical framing, far
/// simpler code on both ends, and the same primitive already proven
/// reliable elsewhere in this project (the MITM proxy, echo-client/
/// server). One shared listener rather than one named pipe per pid also
/// removes the old "must start listening before you inject" ordering
/// fragility.
pub const ENGINE_IPC_PORT: u16 = 48273;

/// Version of the hookcore <-> engine message format. Bump it whenever a
/// message changes in a way an older peer could misread. Both sides report
/// theirs (hookcore in `Hello`); a mismatch is shown as a Diagnostic, never
/// a refusal, because the JSON format already tolerates added fields. A peer
/// that predates this field reports 0.
pub const PROTOCOL_VERSION: u32 = 1;
