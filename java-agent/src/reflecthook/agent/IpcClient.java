package reflecthook.agent;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * Loopback TCP client to the engine's shared IPC listener -- the exact
 * same protocol {@code hookcore::ipc} speaks (see
 * {@code crates/hookcore/src/ipc.rs} and {@code crates/engine/src/ipc.rs}):
 * plain TCP to {@code 127.0.0.1:48273}, 4-byte little-endian length
 * prefix, then a JSON-encoded {@code HookToEngine} message. The engine's
 * accept loop does no validation beyond parsing JSON and reading the
 * {@code process_id} out of {@code Hello} -- confirmed by reading
 * {@code engine::ipc::spawn_listener} directly, not assumed -- so this
 * connects exactly like a `hookcore` instance would, with no Rust-side
 * changes needed to accept it.
 */
final class IpcClient {
    private static final int PORT = 48273; // shared::ENGINE_IPC_PORT

    private final Object writeLock = new Object();
    private OutputStream out;

    IpcClient(long processId, String processName) {
        connect(processId, processName);
    }

    private void connect(long processId, String processName) {
        IOException lastErr = null;
        for (int i = 0; i < 50; i++) {
            try {
                Socket s = new Socket();
                s.connect(new InetSocketAddress("127.0.0.1", PORT), 500);
                // Must happen before this socket's first real read/write --
                // see Hook's own doc on `exemptSockets` for why (this
                // socket's stream classes are the exact same ones
                // SocketStreamTransformer instruments for plain-socket
                // capture, so without this every IPC send would capture
                // itself, forever).
                Hook.registerExemptSocket(s);
                synchronized (writeLock) {
                    out = s.getOutputStream();
                }
                sendRaw("{\"Hello\":{\"process_id\":" + processId + ",\"process_name\":" + Wire.jstr(processName) + "}}");
                startReaderThread(s);
                return;
            } catch (IOException e) {
                lastErr = e;
                try {
                    Thread.sleep(100);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
        System.err.println("[reflecthook-agent] could not connect to engine on 127.0.0.1:" + PORT + ": " + lastErr);
    }

    /** Reads and dispatches incoming {@code EngineToHook} messages on a
     * background thread -- {@code Decision}/{@code Hold} resolve/extend
     * whichever application thread is parked in {@code Hook}'s
     * {@link PendingRegistry} waiting on that exact chunk; anything else
     * ({@code SyncRules}) is parsed and ignored, same as hookcore's own
     * reader does, just so the connection doesn't stall on an unread
     * receive buffer. */
    private void startReaderThread(Socket s) {
        Thread t = new Thread(() -> {
            try {
                InputStream in = s.getInputStream();
                byte[] lenBuf = new byte[4];
                while (readFully(in, lenBuf, 4)) {
                    int len = (lenBuf[0] & 0xFF) | ((lenBuf[1] & 0xFF) << 8) | ((lenBuf[2] & 0xFF) << 16) | ((lenBuf[3] & 0xFF) << 24);
                    byte[] payload = new byte[len];
                    if (!readFully(in, payload, len)) break;
                    try {
                        dispatch(new String(payload, java.nio.charset.StandardCharsets.UTF_8));
                    } catch (Throwable ignored) {
                        // A malformed/unexpected message must never kill
                        // the reader thread -- that would silently stop
                        // every future Decision/Hold from ever arriving,
                        // and every pending write/read would then just
                        // ride out its own timeout instead of failing
                        // fast.
                    }
                }
            } catch (IOException ignored) {
            }
        }, "reflecthook-agent-ipc-reader");
        t.setDaemon(true);
        t.start();
    }

    private static void dispatch(String json) {
        var msg = Wire.asObj(Wire.parse(json));
        if (msg.containsKey("Decision")) {
            var d = Wire.asObj(msg.get("Decision"));
            long connectionSeq = Wire.asLong(d.get("connection_seq"));
            long chunkSeq = Wire.asLong(d.get("chunk_seq"));
            Hook.resolveDecision(connectionSeq, chunkSeq, parseDecision(d.get("decision")));
        } else if (msg.containsKey("Hold")) {
            var h = Wire.asObj(msg.get("Hold"));
            Hook.holdDecision(Wire.asLong(h.get("connection_seq")), Wire.asLong(h.get("chunk_seq")));
        }
        // SyncRules and anything else: nothing to act on, already parsed
        // (and thus fully drained from the stream) above.
    }

    /** {@code InterceptDecision}'s wire shape: the unit variant
     * {@code Drop} is a bare JSON string, {@code Forward{bytes}} is
     * {@code {"Forward":{"bytes":[...]}}} -- serde's standard externally-
     * tagged repr for a mixed unit/struct enum. */
    private static Decision parseDecision(Object raw) {
        if (raw instanceof String s && s.equals("Drop")) return new Decision.Drop();
        var obj = Wire.asObj(raw);
        var forward = Wire.asObj(obj.get("Forward"));
        var bytesList = Wire.asArr(forward.get("bytes"));
        byte[] bytes = new byte[bytesList.size()];
        for (int i = 0; i < bytes.length; i++) bytes[i] = (byte) Wire.asLong(bytesList.get(i));
        return new Decision.Forward(bytes);
    }

    private static boolean readFully(InputStream in, byte[] buf, int len) throws IOException {
        int total = 0;
        while (total < len) {
            int n = in.read(buf, total, len - total);
            if (n < 0) return false;
            total += n;
        }
        return true;
    }

    /** {@code chunkSeq} is the caller's responsibility (not assigned
     * here) -- real interception needs the exact same sequence number
     * both in this message and as the {@link PendingRegistry} key it
     * waits on afterward, so {@code Hook.sendAndWait} assigns it once up
     * front rather than this method picking its own. */
    void sendData(ConnInfo conn, byte[] chunk, boolean clientToServer, String source, long chunkSeq) {
        String connection = "{\"process_id\":" + conn.processId
            + ",\"process_name\":" + Wire.jstr(conn.processName)
            + ",\"local_addr\":" + Wire.jstr(conn.localAddr)
            + ",\"remote_addr\":" + Wire.jstr(conn.remoteAddr)
            + ",\"remote_host\":" + Wire.jstr(conn.remoteHost)
            + ",\"seq\":" + conn.seq
            + "}";
        String direction = clientToServer ? "ClientToServer" : "ServerToClient";
        String json = "{\"Data\":{\"connection\":" + connection
            + ",\"source\":\"" + source + "\""
            + ",\"direction\":\"" + direction + "\""
            + ",\"bytes\":" + Wire.bytesToJsonArray(chunk, 0, chunk.length)
            + ",\"chunk_seq\":" + chunkSeq
            + (conn.udp ? ",\"transport\":\"Udp\"" : "")
            + "}}";
        sendRaw(json);
    }

    void sendClosed(ConnInfo conn) {
        String connection = "{\"process_id\":" + conn.processId
            + ",\"process_name\":" + Wire.jstr(conn.processName)
            + ",\"local_addr\":" + Wire.jstr(conn.localAddr)
            + ",\"remote_addr\":" + Wire.jstr(conn.remoteAddr)
            + ",\"remote_host\":" + Wire.jstr(conn.remoteHost)
            + ",\"seq\":" + conn.seq
            + "}";
        sendRaw("{\"ConnectionClosed\":" + connection + "}");
    }

    void sendDiagnostic(String message) {
        sendRaw("{\"Diagnostic\":{\"message\":" + Wire.jstr(message) + "}}");
    }

    private void sendRaw(String json) {
        byte[] payload = json.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        int len = payload.length;
        byte[] lenBuf = new byte[] { (byte) len, (byte) (len >>> 8), (byte) (len >>> 16), (byte) (len >>> 24) };
        synchronized (writeLock) {
            if (out == null) return;
            try {
                out.write(lenBuf);
                out.write(payload);
                out.flush();
            } catch (IOException ignored) {
                // Same fail-open philosophy as hookcore's own IPC: a lost
                // capture message should never break the real I/O call
                // it's piggybacking on.
            }
        }
    }
}
