package reflecthook.agent;

import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;

/**
 * One connection's identity, as the engine side (`shared::ConnectionId`)
 * expects it -- captured once per {@link Socket}, not recomputed per
 * chunk, since the local/remote addresses and SNI hostname are all fixed
 * for the socket's lifetime once the handshake completes (and cheap
 * fields to get wrong on a closed/closing socket, which `getLocalAddr`
 * etc. can throw on).
 */
final class ConnInfo {
    final long seq;
    final String processName;
    final long processId;
    final String localAddr;
    final String remoteAddr;
    // Not final: a raw PlainSocket-labeled capture on an SSLSocket (see
    // `capture`'s `skipSni`) may create this `ConnInfo` *before* the
    // handshake completes, when SNI isn't safely readable yet -- the
    // later Jsse-labeled hook (which only ever runs post-handshake)
    // backfills it via `backfillRemoteHostFromSslSession`. `volatile`
    // since the raw and decrypted hooks can run on different threads.
    volatile String remoteHost;
    /** Reported as `DataEvent::transport` ("Udp"), read only by the
     * engine's pcapng recorder. Set once, in {@link #captureUdp}. */
    boolean udp;
    private final AtomicLong chunkSeq = new AtomicLong(0);

    private ConnInfo(long seq, long processId, String processName, String localAddr, String remoteAddr, String remoteHost) {
        this.seq = seq;
        this.processId = processId;
        this.processName = processName;
        this.localAddr = localAddr;
        this.remoteAddr = remoteAddr;
        this.remoteHost = remoteHost;
    }

    /** {@code skipSni} must be {@code true} when called from the raw
     * PlainSocket-labeled hook on a socket that turns out to be an
     * {@code SSLSocket} -- that call can land *during* the handshake's
     * own `ClientHello` flush (the very first raw write), and
     * {@code SSLSession.getPeerHost()} is only safe to call once the
     * handshake has actually completed (confirmed live 2026-11-06: an
     * SSL-raw capture always chronologically precedes any Jsse-labeled
     * one on the same socket, since `AppInputStream`/`AppOutputStream`
     * only exist post-handshake -- so the raw path is always the one
     * that would hit this unsafe window, never the Jsse path). */
    static ConnInfo capture(long seq, long processId, String processName, Socket socket, boolean skipSni) {
        String local = formatAddr(socket.getLocalSocketAddress());
        String remote = formatAddr(socket.getRemoteSocketAddress());
        String remoteHost = null;
        if (!skipSni && socket instanceof SSLSocket) {
            try {
                remoteHost = ((SSLSocket) socket).getSession().getPeerHost();
            } catch (Throwable ignored) {
            }
        }
        return new ConnInfo(seq, processId, processName, local, remote, remoteHost);
    }

    /** Called from the Jsse-labeled hook (always safely post-handshake)
     * to fill in SNI that the raw PlainSocket-labeled hook had to skip
     * when it created this entry first. No-op once already set. */
    void backfillRemoteHostFromSslSession(SSLSocket socket) {
        if (remoteHost != null) return;
        try {
            String host = socket.getSession().getPeerHost();
            if (host != null) remoteHost = host;
        } catch (Throwable ignored) {
        }
    }

    /** UDP counterpart to {@link #capture} -- `DatagramSocket` is
     * connectionless and unrelated to `Socket`, so there's no
     * `getRemoteSocketAddress()`/SNI concept at the socket level. Mirrors
     * `hookcore::udp.rs`'s own accepted simplification: one `ConnInfo`
     * per socket for its whole lifetime, with "remote" fixed to whichever
     * peer address the *first* send/receive on it happened to use --
     * good enough for the common one-socket-one-peer case, not a per-
     * datagram remote (a single unconnected socket legitimately talking
     * to many peers would all share this one connection identity). */
    static ConnInfo captureUdp(long seq, long processId, String processName, DatagramSocket socket, InetAddress remoteAddr, int remotePort) {
        String local = formatAddr(socket.getLocalSocketAddress());
        String remote = remoteAddr != null ? (remoteAddr.getHostAddress() + ":" + remotePort) : "unknown";
        ConnInfo info = new ConnInfo(seq, processId, processName, local, remote, null);
        info.udp = true;
        return info;
    }

    /** NIO/{@link SSLEngine} counterpart -- unlike {@code Socket}, an
     * {@code SSLEngine} is deliberately decoupled from any transport at
     * all (pure wrap/unwrap buffer state machine; the application code
     * owns the actual `SocketChannel` and glues the two together itself,
     * differently per framework), so there's no local-address accessor
     * to call here -- "unknown" is genuinely the best this hook point can
     * do. {@code getPeerHost()}/{@code getPeerPort()} reflect whatever
     * the engine was created with (e.g. via {@code SSLContext.
     * createSSLEngine(host, port)}), available immediately, no handshake-
     * timing concern the way {@code SSLSocket.getSession()} has. */
    static ConnInfo captureSslEngine(long seq, long processId, String processName, SSLEngine engine) {
        String remoteHost = engine.getPeerHost();
        String remote = remoteHost != null ? (remoteHost + ":" + engine.getPeerPort()) : "unknown";
        return new ConnInfo(seq, processId, processName, "unknown", remote, remoteHost);
    }

    long nextChunkSeq() {
        return chunkSeq.incrementAndGet();
    }

    private static String formatAddr(java.net.SocketAddress addr) {
        if (!(addr instanceof InetSocketAddress)) return String.valueOf(addr);
        InetSocketAddress a = (InetSocketAddress) addr;
        String host = a.getAddress() != null ? a.getAddress().getHostAddress() : a.getHostString();
        return host + ":" + a.getPort();
    }
}
