package reflecthook.agent;

import java.lang.reflect.Field;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLEngine;

/**
 * Static methods called from the bytecode {@link SocketStreamTransformer}
 * injects into two pairs of JDK stream classes: JSSE's
 * {@code sun.security.ssl.SSLSocketImpl$AppInputStream}/
 * {@code $AppOutputStream} (TLS plaintext boundary, {@code source="Jsse"})
 * and plain {@code java.net.Socket$SocketInputStream}/
 * {@code $SocketOutputStream} (unencrypted socket I/O,
 * {@code source="PlainSocket"} -- confirmed live 2026-11-05 many real
 * apps still don't encrypt at all, same reasoning this project's native
 * Winsock hooks already cover for non-Java processes). This class (and
 * everything it transitively calls) must be reachable from the
 * bootstrap classloader, since the JSSE pair are bootstrap-loaded JDK
 * classes and a class's constant-pool references are resolved using its
 * *own* defining classloader (see {@link ReflectHookAgent#install}'s
 * {@code appendToBootstrapClassLoaderSearch} call, which is what makes
 * that true here) -- the plain-socket pair don't strictly need this
 * (they're regular exported {@code java.net} classes, no module-opening
 * required either), but sharing one Hook class for both is simpler than
 * splitting it.
 */
public final class Hook {
    private static volatile IpcClient ipc;
    private static final AtomicLong connSeqCounter = new AtomicLong(0);
    // Keyed by the owning Socket's identity (default Object#equals/
    // #hashCode -- reference identity, which is exactly right: the same
    // physical socket for the connection's whole lifetime), so every
    // chunk on one connection shares one seq and one chunk_seq counter.
    private static final Map<Socket, ConnInfo> connections = new ConcurrentHashMap<>();
    // UDP counterpart -- `DatagramSocket` shares no supertype with
    // `Socket` (both just extend Object), so it needs its own identity
    // map rather than reusing `connections`.
    private static final Map<DatagramSocket, ConnInfo> udpConnections = new ConcurrentHashMap<>();
    // NIO/SSLEngine counterpart -- one entry per engine instance (its own
    // reference identity), same role as `connections`/`udpConnections`.
    private static final Map<SSLEngine, ConnInfo> sslEngineConnections = new ConcurrentHashMap<>();
    // Set around ConscryptWriteSingleArgAdvice's call into the real
    // write(byte[]) body (which internally calls wrap() itself on
    // Conscrypt's classic socket -- see that class' own doc) so
    // beforeWrap treats that *internal* wrap() call as a no-op
    // pass-through instead of a second, redundant decision round-trip
    // for bytes already decided once at the write(byte[]) level.
    private static final ThreadLocal<Boolean> suppressWrapForClassicWrite = ThreadLocal.withInitial(() -> false);
    // Confirmed live 2026-11-05: without this, `IpcClient`'s own plain
    // `Socket` connection to the engine gets self-captured too, since its
    // `SocketOutputStream` is literally the same class
    // `SocketStreamTransformer` instruments for plain-socket traffic --
    // every real `write()` triggers a capture that sends *more* bytes
    // over that same socket, triggering another capture, forever (hung
    // the JVM in testing). Same role `hookcore::hooks::register_exempt_socket`
    // plays for the native Winsock hooks, for the exact same reason.
    private static final Set<Socket> exemptSockets = ConcurrentHashMap.newKeySet();
    // Confirmed live 2026-11-05: calling `ipc.sendData` (a blocking
    // synchronous network write) directly from the instrumented method
    // body breaks TLS handshakes specifically when the retransformed
    // `Socket$SocketOutputStream` is invoked from *inside* JSSE's own
    // internal record-flush path (dynamic-attach-to-an-already-running-
    // JVM only -- never reproduces on a fresh class load). Decisively
    // ruled out: a true no-op retransform (bytes completely unchanged)
    // does *not* break anything, so this isn't a bare JVMTI
    // retransformation limitation -- it's specifically triggered by the
    // *blocking I/O call* this hook makes, from within that specific
    // calling context. Dispatching to this background queue instead
    // means the instrumented method body never blocks on anything beyond
    // an in-memory enqueue.
    private static final BlockingQueue<Runnable> sendQueue = new LinkedBlockingQueue<>();
    // Real interception: the calling (application) thread parks here
    // waiting for the engine's Decision, resolved by IpcClient's reader
    // thread once it arrives. Deliberately *not* a direct blocking IPC
    // write from the application thread itself -- the actual send still
    // goes through `sendQueue`'s background thread, same as every
    // fire-and-forget capture already did. Only the *wait* is new; the
    // one thing already confirmed safe under dynamic attach (the queued,
    // off-thread send) is unchanged.
    private static final PendingRegistry pendingRegistry = new PendingRegistry();

    private Hook() {}

    static void registerExemptSocket(Socket socket) {
        exemptSockets.add(socket);
    }

    public static synchronized void init() {
        if (ipc == null) {
            long pid = ProcessHandle.current().pid();
            String name = ProcessHandle.current().info().command().map(Hook::baseName).orElse("java");
            ipc = new IpcClient(pid, name);
            Thread sender = new Thread(Hook::runSendLoop, "reflecthook-agent-sender");
            sender.setDaemon(true);
            sender.start();
        }
    }

    private static String baseName(String path) {
        int i = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
        return i >= 0 ? path.substring(i + 1) : path;
    }

    /** Called *after* a real {@code read(byte[],int,int)} returns a real
     * count ({@code n > 0}) -- reports the bytes actually read, blocks
     * for the engine's decision, then overwrites {@code buf[off..]} with
     * whatever should actually be delivered to the application and
     * returns the new count to use instead of {@code n}. {@code cap} is
     * the caller's full requested length (not {@code n}) -- an edit may
     * grow up to the buffer's real capacity, same bound
     * {@code hookcore::winsock}'s own `recv` hook uses. */
    public static int afterRead(Object streamInstance, byte[] buf, int off, int cap, int n, String source) {
        if (n <= 0 || ipc == null) return n;
        try {
            ConnInfo conn = connInfoFor(streamInstance, source);
            if (conn == null) return n;
            byte[] chunk = Arrays.copyOfRange(buf, off, off + n);
            byte[] applied = applyDecision(sendAndWait(conn, chunk, false, source), chunk);
            int written = Math.min(applied.length, cap);
            System.arraycopy(applied, 0, buf, off, written);
            return written;
        } catch (Throwable ignored) {
            // A capture-path failure must never surface as a real I/O
            // exception to the instrumented application.
            return n;
        }
    }

    /** Single-byte {@code read()} counterpart. Content-editable (the
     * returned byte can differ from {@code b}), but {@code Drop} is
     * treated as forward-unchanged here -- truly dropping a single-byte
     * call would need restructuring the method's control flow, not just
     * replacing a value, and single-byte I/O isn't a real traffic path
     * worth that complexity. */
    public static int afterReadByte(Object streamInstance, int b, String source) {
        if (b < 0 || ipc == null) return b;
        try {
            ConnInfo conn = connInfoFor(streamInstance, source);
            if (conn == null) return b;
            byte[] chunk = { (byte) b };
            return applySingleByteDecision(sendAndWait(conn, chunk, false, source), b);
        } catch (Throwable ignored) {
            return b;
        }
    }

    /** Called *before* a real {@code write(byte[],int,int)} -- reports
     * the bytes about to be sent, blocks for the engine's decision, and
     * returns the bytes that should actually be written instead (the
     * caller replaces its own {@code b}/{@code off}/{@code len} locals
     * with this array before the real write body runs -- see
     * {@code SocketStreamTransformer.WriteArrayAdvice}). */
    public static byte[] beforeWrite(Object streamInstance, byte[] buf, int off, int len, String source) {
        if (len <= 0 || ipc == null) return copyOf(buf, off, len);
        try {
            ConnInfo conn = connInfoFor(streamInstance, source);
            byte[] chunk = Arrays.copyOfRange(buf, off, off + len);
            if (conn == null) return chunk;
            return applyDecision(sendAndWait(conn, chunk, true, source), chunk);
        } catch (Throwable ignored) {
            return copyOf(buf, off, len);
        }
    }

    /** Single-byte {@code write(int)} counterpart -- same Drop caveat as
     * {@link #afterReadByte}. */
    public static int beforeWriteByte(Object streamInstance, int b, String source) {
        if (ipc == null) return b;
        try {
            ConnInfo conn = connInfoFor(streamInstance, source);
            if (conn == null) return b;
            byte[] chunk = { (byte) b };
            return applySingleByteDecision(sendAndWait(conn, chunk, true, source), b);
        } catch (Throwable ignored) {
            return b;
        }
    }

    /** Called *before* a real {@code DatagramSocket.send(DatagramPacket)}.
     * Unlike the TCP write path, there's no local-variable rewriting
     * needed here: {@code DatagramPacket} is a mutable, public-API
     * object, so the decided bytes are applied by calling
     * {@code p.setData(...)} directly, in place, before the real send
     * body (which reads the packet's *current* state) runs. */
    public static void beforeDatagramSend(DatagramSocket socket, java.net.DatagramPacket p, String source) {
        if (ipc == null) return;
        try {
            byte[] chunk = Arrays.copyOfRange(p.getData(), p.getOffset(), p.getOffset() + p.getLength());
            ConnInfo conn = udpConnInfoFor(socket, p.getAddress(), p.getPort());
            byte[] applied = applyDecision(sendAndWait(conn, chunk, true, source), chunk);
            if (!Arrays.equals(applied, chunk)) p.setData(applied, 0, applied.length);
        } catch (Throwable ignored) {
        }
    }

    /** Called *after* a real {@code DatagramSocket.receive(DatagramPacket)}
     * returns -- {@code p} already holds the real datagram's data and
     * sender address at this point; overwritten in place with the
     * decided bytes before the method actually returns to its caller. */
    public static void afterDatagramReceive(DatagramSocket socket, java.net.DatagramPacket p, String source) {
        if (ipc == null || p.getLength() <= 0) return;
        try {
            byte[] chunk = Arrays.copyOfRange(p.getData(), p.getOffset(), p.getOffset() + p.getLength());
            ConnInfo conn = udpConnInfoFor(socket, p.getAddress(), p.getPort());
            byte[] applied = applyDecision(sendAndWait(conn, chunk, false, source), chunk);
            if (!Arrays.equals(applied, chunk)) p.setData(applied, 0, applied.length);
        } catch (Throwable ignored) {
        }
    }

    public static void onDatagramSocketClosed(DatagramSocket socket) {
        if (ipc == null) return;
        try {
            ConnInfo conn = udpConnections.remove(socket);
            if (conn != null) ipc.sendClosed(conn);
        } catch (Throwable ignored) {
        }
    }

    private static ConnInfo udpConnInfoFor(DatagramSocket socket, InetAddress addr, int port) {
        return udpConnections.computeIfAbsent(socket, s -> {
            long pid = ProcessHandle.current().pid();
            String name = ProcessHandle.current().info().command().map(Hook::baseName).orElse("java");
            return ConnInfo.captureUdp(connSeqCounter.incrementAndGet(), pid, name, s, addr, port);
        });
    }

    /** Called *before* a real {@code SSLEngineImpl.wrap(ByteBuffer[],int,
     * int,ByteBuffer)} -- the NIO/{@code SSLEngine} counterpart to
     * {@link #beforeWrite}. Handles true multi-buffer gather
     * ({@code length > 1}), not just the common single-buffer case --
     * confirmed live 2026-11-06 against a real app
     * ({@code java.net.http.HttpClient}, the JDK's own built-in client)
     * that this isn't a hypothetical: its actual HTTP/2 request path
     * calls {@code wrap} with 4 source buffers in one call, which an
     * earlier {@code length == 1}-only version of this hook silently
     * never captured at all. Reports whatever's currently *available*
     * across {@code srcs[offset..offset+length)} (position to limit,
     * concatenated), not a confirmed-consumed count -- same "report
     * what's being offered" convention {@link #beforeWrite} already
     * uses, for the same reason: there's no "confirmed sent" signal
     * available any earlier on a write path. Edits of any length
     * (including Drop) are applied via {@link #applyMultiBufferEdit} --
     * see its own doc for why growing/shrinking in place (not swapping
     * the buffer objects, the way {@code beforeWrite} swaps a `byte[]`)
     * is what's required here. A grown edit that doesn't fit even at
     * {@code srcs}' own full real capacity fails open (forwards the
     * original bytes) rather than attempt anything cleverer at this
     * level -- confirmed live 2026-11-06, across three different
     * attempts, that growing *this* call's own gather set can't actually
     * work for a caller like Conscrypt's classic socket: whatever
     * `wrap()` itself consumes/produces, that caller separately computes
     * its own expected byte count from the *original*, pre-edit write()
     * call before `wrap()` is ever invoked, so no rewrite of `wrap()`'s
     * own arguments can satisfy a check made of a value it never sees.
     * See {@code SocketStreamTransformer.ConscryptWriteSingleArgAdvice}
     * for where that case is actually handled instead -- one level up,
     * before that expected count is ever computed. Skipped entirely
     * (via {@link #suppressWrapForClassicWrite}) when this call is the
     * *internal* `wrap()` that path's own real `write(byte[])` body
     * makes, which has already been decided once there. */
    public static void beforeWrap(Object engine, ByteBuffer[] srcs, int offset, int length, String source) {
        if (ipc == null || srcs == null || length <= 0) return;
        if (Boolean.TRUE.equals(suppressWrapForClassicWrite.get())) return;
        try {
            byte[] chunk = readAvailable(srcs, offset, length);
            if (chunk.length == 0) return;
            ConnInfo conn = sslEngineConnInfoFor((SSLEngine) engine);
            Decision d = sendAndWait(conn, chunk, true, source);
            byte[] applied = applyDecision(d, chunk);
            if (!Arrays.equals(applied, chunk) && fitsInBuffers(srcs, offset, length, null, applied.length)) {
                applyMultiBufferEdit(srcs, offset, length, null, applied, false);
            }
        } catch (Throwable ignored) {
        }
    }

    /** Conscrypt-only counterpart to {@link #beforeWrite}, for its
     * {@code SSLOutputStream}'s own {@code write(byte[])} override --
     * see {@code SocketStreamTransformer.ConscryptWriteSingleArgAdvice}'s
     * doc for why this specific method, not {@code beforeWrite} or
     * {@link #beforeWrap}, is the one place an edit that grows or
     * shrinks the write can actually work for Conscrypt's classic
     * socket. Sets {@link #suppressWrapForClassicWrite} so the
     * {@code wrap()} call this method's real body makes internally,
     * right after this advice returns, is a no-op pass-through instead
     * of a second decision round-trip -- cleared by {@link
     * #afterWriteSingleArg} once that real body (and its internal
     * {@code wrap()} call) has returned. */
    public static byte[] beforeWriteSingleArg(Object streamInstance, byte[] b, String source) {
        if (ipc == null) return b;
        try {
            ConnInfo conn = connInfoFor(streamInstance, source);
            if (conn == null) return b;
            byte[] applied = applyDecision(sendAndWait(conn, b, true, source), b);
            suppressWrapForClassicWrite.set(true);
            return applied;
        } catch (Throwable ignored) {
            return b;
        }
    }

    /** Paired with {@link #beforeWriteSingleArg}; see its doc. */
    public static void afterWriteSingleArg() {
        suppressWrapForClassicWrite.set(false);
    }

    /** Called *after* a real {@code SSLEngineImpl.unwrap(ByteBuffer,
     * ByteBuffer[],int,int)} -- the NIO/{@code SSLEngine} counterpart to
     * {@link #afterRead}. Handles true multi-buffer scatter
     * ({@code length > 1}), not just the common single-buffer case --
     * {@code startPositions[i]} (each {@code dsts[offset+i]}'s position
     * *before* the real call, captured by {@link #captureStartPositions}
     * in the advice's {@code onMethodEnter}) is compared against that
     * same buffer's *current* position to know exactly how much it
     * individually received, since the real call can scatter output
     * unevenly across the buffers. This one is precise (unlike the write
     * side), since it's computed after the real outcome is already
     * known -- same "capture the real outcome" discipline
     * {@link #afterRead} already uses. */
    public static void afterUnwrap(Object engine, ByteBuffer[] dsts, int offset, int length, int[] startPositions, String source) {
        if (ipc == null || dsts == null || length <= 0) return;
        try {
            byte[] chunk = readProduced(dsts, offset, length, startPositions);
            if (chunk.length == 0) return;
            ConnInfo conn = sslEngineConnInfoFor((SSLEngine) engine);
            byte[] applied = applyDecision(sendAndWait(conn, chunk, false, source), chunk);
            if (!Arrays.equals(applied, chunk) && fitsInBuffers(dsts, offset, length, startPositions, applied.length)) {
                applyMultiBufferEdit(dsts, offset, length, startPositions, applied, true);
            }
        } catch (Throwable ignored) {
        }
    }

    /** Called from {@code UnwrapAdvice}'s {@code onMethodEnter} (before
     * the real {@code unwrap} runs) to record each target buffer's
     * starting position -- needed afterward to know each one's
     * individual share of a scattered result, and done here in Java
     * rather than as a hand-rolled bytecode loop (dynamic-length array
     * construction is easy here, fiddly in raw ASM). */
    public static int[] captureStartPositions(ByteBuffer[] bufs, int offset, int length) {
        int[] out = new int[length];
        for (int i = 0; i < length; i++) out[i] = bufs[offset + i].position();
        return out;
    }

    /** Concatenates whatever's currently *available* (position to
     * limit) across {@code bufs[offset..offset+length)}, in order --
     * the pre-call read for {@link #beforeWrap}. */
    private static byte[] readAvailable(ByteBuffer[] bufs, int offset, int length) {
        int total = 0;
        for (int i = 0; i < length; i++) total += bufs[offset + i].remaining();
        byte[] out = new byte[total];
        int pos = 0;
        for (int i = 0; i < length; i++) {
            ByteBuffer b = bufs[offset + i];
            int n = b.remaining();
            if (n > 0) b.get(b.position(), out, pos, n);
            pos += n;
        }
        return out;
    }

    /** Concatenates each buffer's actual individual delta
     * (current position minus its recorded {@code startPositions[i]})
     * across {@code bufs[offset..offset+length)}, in order -- the
     * post-call read for {@link #afterUnwrap}, precise per-buffer even
     * when the real call scattered output unevenly. */
    private static byte[] readProduced(ByteBuffer[] bufs, int offset, int length, int[] startPositions) {
        int[] producedPerBuf = new int[length];
        int total = 0;
        for (int i = 0; i < length; i++) {
            int n = bufs[offset + i].position() - startPositions[i];
            producedPerBuf[i] = n;
            total += n;
        }
        byte[] out = new byte[total];
        int pos = 0;
        for (int i = 0; i < length; i++) {
            int n = producedPerBuf[i];
            if (n > 0) {
                bufs[offset + i].get(startPositions[i], out, pos, n);
                pos += n;
            }
        }
        return out;
    }

    /** Whether an edit of {@code editedLength} bytes can be fully placed
     * across {@code bufs[offset..offset+length)} via {@link
     * #applyMultiBufferEdit} without exceeding any buffer's real {@code
     * capacity()} -- the upfront check that replaced truncating as the
     * overflow fallback (see that method's doc for why). Same {@code
     * startPositions} convention: {@code null} for the pre-call {@code
     * wrap} case (room measured from each buffer's current position),
     * the recorded pre-call positions for the post-call {@code unwrap}
     * case. */
    private static boolean fitsInBuffers(ByteBuffer[] bufs, int offset, int length, int[] startPositions, int editedLength) {
        return editedLength <= totalRoom(bufs, offset, length, startPositions);
    }

    /** Sums each buffer's own real spare capacity (capacity minus its
     * write-from position) across {@code bufs[offset..offset+length)} --
     * shared by {@link #fitsInBuffers} and {@link #beforeWrap}'s own
     * base/overflow split. */
    private static int totalRoom(ByteBuffer[] bufs, int offset, int length, int[] startPositions) {
        int totalRoom = 0;
        for (int i = 0; i < length; i++) {
            ByteBuffer buf = bufs[offset + i];
            int fromPos = startPositions != null ? startPositions[i] : buf.position();
            totalRoom += Math.max(buf.capacity() - fromPos, 0);
        }
        return totalRoom;
    }

    /** Distributes an edit of possibly different total length across
     * {@code bufs[offset..offset+length)} sequentially, in place,
     * preserving each buffer's own object identity -- critical for
     * {@code SSLEngine}: unlike {@code beforeWrite}'s {@code byte[]}
     * args (a single fire-and-forget call, nothing else holds a
     * reference afterward), the real {@code wrap}/{@code unwrap} caller
     * tracks an ongoing position on these *same* buffer objects across
     * potentially many calls, so swapping in different objects the way
     * {@code beforeWrite} swaps a `byte[]` would silently desync the
     * caller's own bookkeeping (confirmed live 2026-11-06: this is
     * exactly why the first version of this hook only supported same-
     * length edits). Writes into each buffer up to its own real
     * capacity before overflowing into the next, mirroring how the real
     * call itself gathers/scatters across multiple buffers -- real
     * application buffers are typically allocated with slack beyond
     * their current content (e.g. sized to the TLS session's max
     * application-data size), so this covers the common case. Callers
     * must check {@link #fitsInBuffers} first and skip the edit entirely
     * (forward the original bytes) when it doesn't fit anywhere --
     * confirmed live 2026-11-06 that truncating here instead is not a
     * safe fallback: Conscrypt's classic-socket write path stages each
     * write() call in a buffer sized to *exactly* that call's length
     * (zero slack, unlike JSSE's SSLEngine apps), so a growing edit there
     * always hits this case, and a silent truncation was observed
     * dropping a trailing newline and hanging a line-based peer. Object-
     * identity swapping was also tried and rejected: Conscrypt's own
     * write loop separately tracks the *original* buffer object's
     * {@code remaining()} after the call to confirm how much it
     * consumed, so swapping in a new object (even though the real caller
     * re-reads {@code bufs[offset+i]} from the array afterward) left the
     * original object looking untouched and threw {@code SSLException:
     * Engine did not read the correct number of bytes}.
     *
     * @param startPositions {@code null} to use each buffer's *current*
     *     position as the write-from point (the pre-call {@code wrap}
     *     case, where nothing's been consumed yet); the recorded
     *     pre-call positions (the post-call {@code unwrap} case, where
     *     current positions already reflect the real, un-edited result)
     *     otherwise.
     * @param advancePosition {@code true} for the post-call ({@code
     *     unwrap}) case, where the caller reads based on each buffer's
     *     current position afterward, so it must be explicitly moved to
     *     reflect the edited length; {@code false} for the pre-call
     *     ({@code wrap}) case, where only the limit needs adjusting. */
    private static void applyMultiBufferEdit(ByteBuffer[] bufs, int offset, int length, int[] startPositions, byte[] edited, boolean advancePosition) {
        int editPos = 0;
        for (int i = 0; i < length; i++) {
            ByteBuffer buf = bufs[offset + i];
            int fromPos = startPositions != null ? startPositions[i] : buf.position();
            int remaining = edited.length - editPos;
            int room = Math.max(buf.capacity() - fromPos, 0);
            int n = Math.max(Math.min(room, remaining), 0);
            int end = fromPos + n;
            // Absolute put(int,byte[],int,int) is bounds-checked against
            // limit(), not capacity() -- confirmed live 2026-11-06 via a
            // standalone test (IndexOutOfBoundsException on a growing
            // edit even though `n` was already computed to fit within
            // real capacity). Grow the limit first so the put itself is
            // in bounds; the final limit/position set below still ends
            // up correct either way (and correctly shrinks too).
            if (end > buf.limit()) buf.limit(end);
            if (n > 0) buf.put(fromPos, edited, editPos, n);
            if (advancePosition) {
                buf.position(end);
            } else {
                buf.limit(end);
            }
            editPos += n;
        }
    }

    private static ConnInfo sslEngineConnInfoFor(SSLEngine engine) {
        return sslEngineConnections.computeIfAbsent(engine, e -> {
            long pid = ProcessHandle.current().pid();
            String name = ProcessHandle.current().info().command().map(Hook::baseName).orElse("java");
            return ConnInfo.captureSslEngine(connSeqCounter.incrementAndGet(), pid, name, e);
        });
    }

    private static byte[] copyOf(byte[] buf, int off, int len) {
        return len <= 0 ? new byte[0] : Arrays.copyOfRange(buf, off, off + len);
    }

    /** {@code null} (timeout/no engine) and {@code Drop} both fail open
     * to "use the original bytes unchanged" for single-byte calls --
     * see the Drop caveat on {@link #afterReadByte}/{@link #beforeWriteByte}. */
    private static int applySingleByteDecision(Decision d, int original) {
        if (d instanceof Decision.Forward f && f.bytes().length > 0) return f.bytes()[0] & 0xFF;
        return original;
    }

    private static byte[] applyDecision(Decision d, byte[] original) {
        if (d instanceof Decision.Forward f) return f.bytes();
        if (d instanceof Decision.Drop) return new byte[0];
        return original; // null -- timeout or no engine connected, fail open
    }

    /** Assigns this chunk's sequence number, hands the actual blocking
     * IPC send off to {@code sendQueue}'s background thread (never the
     * calling application thread -- see that field's own doc comment),
     * then parks the calling thread on {@code pendingRegistry} until the
     * engine's {@code Decision} arrives or it times out. */
    private static Decision sendAndWait(ConnInfo conn, byte[] chunk, boolean clientToServer, String source) {
        long chunkSeq = conn.nextChunkSeq();
        sendQueue.offer(() -> ipc.sendData(conn, chunk, clientToServer, source, chunkSeq));
        return pendingRegistry.waitForDecision(new PendingRegistry.Key(conn.seq, chunkSeq));
    }

    /** Called from {@link IpcClient}'s reader thread when the engine's
     * {@code Hold} arrives for this chunk. */
    static void holdDecision(long connectionSeq, long chunkSeq) {
        pendingRegistry.hold(new PendingRegistry.Key(connectionSeq, chunkSeq));
    }

    /** Called from {@link IpcClient}'s reader thread when the engine's
     * {@code Decision} arrives for this chunk. */
    static void resolveDecision(long connectionSeq, long chunkSeq, Decision decision) {
        pendingRegistry.resolve(new PendingRegistry.Key(connectionSeq, chunkSeq), decision);
    }

    private static void runSendLoop() {
        while (true) {
            Runnable task;
            try {
                task = sendQueue.take();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            try {
                task.run();
            } catch (Throwable ignored) {
                // One send failing must never stop the loop from
                // processing everything queued after it.
            }
        }
    }

    public static void onStreamClosed(Object streamInstance) {
        if (ipc == null) return;
        try {
            // `CloseAdvice` calls this for all four existing stream pairs
            // without a `source` argument -- `socketOf` already resolves
            // every one of them. BC's pair is the only one it can't
            // (`socketOfBc`'s own doc explains why), so it's tried second,
            // as a fallback that's a true no-op for every other pair
            // (socketOf never returns null for them in practice).
            Socket socket = socketOf(streamInstance);
            if (socket == null) socket = socketOfBc(streamInstance);
            if (socket == null) return;
            ConnInfo conn = connections.remove(socket);
            if (conn != null) {
                ipc.sendClosed(conn);
            }
        } catch (Throwable ignored) {
        }
    }

    private static ConnInfo connInfoFor(Object streamInstance, String source) throws Exception {
        Socket socket = "Bc".equals(source) ? socketOfBc(streamInstance) : socketOf(streamInstance);
        if (socket == null || exemptSockets.contains(socket)) return null;
        // A "PlainSocket"-labeled call whose resolved socket is actually
        // an SSLSocket means this is TLS's own raw record layer (the
        // handshake, and ciphertext application-data records) --
        // `SSLSocketImpl` physically writes/reads through this exact
        // `Socket$SocketOutputStream`/`$SocketInputStream` pair itself
        // (it IS-A Socket, no separate nested plain socket involved), so
        // the plain-socket hook sees it too, even though it's not real
        // unencrypted traffic -- shown as raw ciphertext alongside the
        // real plaintext the Jsse-labeled hook already captures for the
        // same connection, same "raw + decrypted side by side" view every
        // native hookcore source already gives. `skipSni` is still
        // required here: confirmed live 2026-11-06 that letting
        // `ConnInfo.capture`'s SNI lookup (`SSLSocket.getSession()`) run
        // from *inside* the handshake's own ClientHello flush -- the very
        // first write this hook ever sees on such a socket -- reentrantly
        // disrupts the handshake (`SocketException: Socket closed`
        // surfacing in the application's own `startHandshake` call). The
        // raw hook always creates this entry first in practice (it sees
        // the handshake's own bytes; the Jsse pair only exists post-
        // handshake), so SNI gets backfilled below once the Jsse side
        // runs, rather than looked up here.
        boolean sslRaw = "PlainSocket".equals(source) && socket instanceof javax.net.ssl.SSLSocket;
        ConnInfo conn = connections.computeIfAbsent(socket, s -> {
            long pid = ProcessHandle.current().pid();
            String name = ProcessHandle.current().info().command().map(Hook::baseName).orElse("java");
            return ConnInfo.capture(connSeqCounter.incrementAndGet(), pid, name, s, sslRaw);
        });
        if (!sslRaw && socket instanceof javax.net.ssl.SSLSocket) {
            conn.backfillRemoteHostFromSslSession((javax.net.ssl.SSLSocket) socket);
        }
        return conn;
    }

    // `AppInputStream`/`AppOutputStream` are non-static inner classes of
    // `SSLSocketImpl`, with a synthetic `this$0` field of declared type
    // `sun.security.ssl.SSLSocketImpl` (itself a `Socket` via
    // `BaseSSLSocketImpl`/`SSLSocket`) -- confirmed live 2026-11-05 via
    // reflection on a real JDK 21 socket. `SocketInputStream`/
    // `SocketOutputStream` instead declare an explicit `parent` field of
    // type `java.net.Socket` (also confirmed live, same session) --
    // different name, same shape -- hence the fallback scan for any
    // field whose type *is* a `Socket`, rather than hard-failing on a
    // javac-implementation-detail field-naming difference.
    private static Socket socketOf(Object streamInstance) throws Exception {
        return resolveOwningSocket(streamInstance);
    }

    private static Socket resolveOwningSocket(Object obj) throws Exception {
        Class<?> c = obj.getClass();
        Field f;
        try {
            f = c.getDeclaredField("this$0");
        } catch (NoSuchFieldException e) {
            f = null;
            for (Field candidate : c.getDeclaredFields()) {
                if (Socket.class.isAssignableFrom(candidate.getType())) {
                    f = candidate;
                    break;
                }
            }
            if (f == null) return null;
        }
        f.setAccessible(true);
        Object outer = f.get(obj);
        return (outer instanceof Socket) ? (Socket) outer : null;
    }

    /** Resolves connection identity for BOTH of BC's own hook pairs --
     * its native TLS API ({@code org.bouncycastle.tls.TlsInputStream}/
     * {@code TlsOutputStream}, bypassing JSSE entirely) AND BCJSSE, its
     * own JSSE *provider* (reached via standard {@code javax.net.ssl}:
     * {@code ProvSSLSocketDirect}/{@code ProvSSLSocketWrap}'s nested
     * {@code $AppDataInput}/{@code $AppDataOutput} pairs). These need
     * genuinely different resolution: BCJSSE's pair resolves via the
     * plain {@code this$0} lookup directly (confirmed live via
     * {@code javap}: their {@code this$0} field's declared type already
     * IS a {@code Socket}, through {@code ProvSSLSocketBase extends
     * SSLSocket}), so {@link #resolveOwningSocket} alone already handles
     * them, tried first below. BC-native's own pair has no such field at
     * all -- only a private final {@code handler} field ({@code
     * TlsProtocol}) -- confirmed live via {@code javap} against the real
     * {@code bctls-jdk18on} jar. {@code TlsProtocol} has
     * its own {@code recordStream} field ({@code RecordStream}), which in
     * turn has {@code input}/{@code output} fields holding whatever raw
     * streams the app constructed the protocol with -- when that's a real
     * {@code Socket}'s own {@code getInputStream()}/{@code
     * getOutputStream()} (the common case: BC's native TLS API takes
     * plain streams, there's no {@code Socket}-convenience constructor at
     * all), those are {@code java.net.Socket$Socket{Input,Output}Stream}
     * instances -- exactly what {@link #resolveOwningSocket}'s field-scan
     * fallback already knows how to open up. Chaining through gives the
     * SAME real {@code Socket} the plain-socket hook already keys its own
     * raw-ciphertext capture by, unifying BC's ciphertext and plaintext
     * under one {@code ConnInfo} for free -- same "raw + decrypted side
     * by side" outcome the existing JSSE {@code sslRaw} case gets, just
     * arrived at via shared identity rather than a special flag (BC's
     * resolved socket is a plain {@code Socket}, never an
     * {@code SSLSocket}, so {@code sslRaw} itself correctly never fires
     * for it). No BouncyCastle class is referenced by name or type
     * anywhere here -- only field names via reflection -- so this agent
     * still has zero compile-time dependency on BouncyCastle itself. */
    private static Socket socketOfBc(Object streamInstance) throws Exception {
        // BCJSSE's own pair (`ProvSSLSocketDirect$AppData{Input,Output}`/
        // `ProvSSLSocketWrap$AppData{Input,Output}`) resolve via the
        // plain `this$0` lookup directly -- `resolveOwningSocket` already
        // handles this (their `this$0` field's declared type IS a
        // `Socket`, via `ProvSSLSocketBase extends SSLSocket`), so try it
        // first before falling through to BC-native's own `handler`-chain
        // below, which is what BC-native's pair (no direct `Socket`
        // field at all) actually needs.
        Socket direct = resolveOwningSocket(streamInstance);
        if (direct != null) return direct;
        Object handler = getField(streamInstance, "handler");
        if (handler == null) return null;
        Object recordStream = getField(handler, "recordStream");
        if (recordStream == null) return null;
        Object raw = getField(recordStream, "output");
        if (raw == null) raw = getField(recordStream, "input");
        if (raw == null) return null;
        return resolveOwningSocket(raw);
    }

    private static Object getField(Object obj, String name) throws Exception {
        Class<?> c = obj.getClass();
        while (c != null) {
            try {
                Field f = c.getDeclaredField(name);
                f.setAccessible(true);
                return f.get(obj);
            } catch (NoSuchFieldException e) {
                c = c.getSuperclass();
            }
        }
        return null;
    }
}
