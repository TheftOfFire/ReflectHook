package reflecthook.agent;

import java.io.File;
import java.lang.instrument.Instrumentation;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.jar.JarFile;

/**
 * Entry point for both static ({@code -javaagent:reflecthook-agent.jar}) and
 * dynamic (Attach API) agent loading.
 *
 * <p>{@code sun.security.ssl.SSLSocketImpl$AppInputStream}/
 * {@code $AppOutputStream} are loaded by the bootstrap classloader (core
 * JDK classes), so once {@link SocketStreamTransformer} rewrites their
 * bytecode to call into {@link Hook}, the JVM needs to resolve
 * {@code reflecthook.agent.Hook} using *that same* bootstrap classloader -- a
 * class's constant-pool references are always resolved via its own
 * defining classloader, never the caller's. Hence
 * {@code appendToBootstrapClassLoaderSearch}, the same mechanism real
 * APM agents (New Relic, Datadog, etc.) use to instrument JDK-internal
 * classes. (The plain-socket pair {@link SocketStreamTransformer} also
 * instruments, {@code java.net.Socket$Socket{Input,Output}Stream}, are
 * regular exported {@code java.net} classes needing none of this --
 * harmless to append them to the bootstrap search too, so one install
 * path covers both pairs.)
 */
public final class ReflectHookAgent {
    private static final String JSSE_INPUT = "sun.security.ssl.SSLSocketImpl$AppInputStream";
    private static final String JSSE_OUTPUT = "sun.security.ssl.SSLSocketImpl$AppOutputStream";
    private static final String PLAIN_INPUT = "java.net.Socket$SocketInputStream";
    private static final String PLAIN_OUTPUT = "java.net.Socket$SocketOutputStream";
    private static final String DATAGRAM_SOCKET = "java.net.DatagramSocket";
    private static final String SSL_ENGINE_IMPL = "sun.security.ssl.SSLEngineImpl";
    private static final String CONSCRYPT_INPUT = "org.conscrypt.ConscryptEngineSocket$SSLInputStream";
    private static final String CONSCRYPT_OUTPUT = "org.conscrypt.ConscryptEngineSocket$SSLOutputStream";
    private static final String CONSCRYPT_ENGINE = "org.conscrypt.ConscryptEngine";
    private static final String BC_INPUT = "org.bouncycastle.tls.TlsInputStream";
    private static final String BC_OUTPUT = "org.bouncycastle.tls.TlsOutputStream";
    private static final String BC_JSSE_DIRECT_INPUT = "org.bouncycastle.jsse.provider.ProvSSLSocketDirect$AppDataInput";
    private static final String BC_JSSE_DIRECT_OUTPUT = "org.bouncycastle.jsse.provider.ProvSSLSocketDirect$AppDataOutput";
    private static final String BC_JSSE_WRAP_INPUT = "org.bouncycastle.jsse.provider.ProvSSLSocketWrap$AppDataInput";
    private static final String BC_JSSE_WRAP_OUTPUT = "org.bouncycastle.jsse.provider.ProvSSLSocketWrap$AppDataOutput";
    private static final String BC_JSSE_ENGINE = "org.bouncycastle.jsse.provider.ProvSSLEngine";

    // Guards the whole install+retransform sequence against running more
    // than once in a JVM's lifetime -- confirmed live 2026-11-06: without
    // this, attaching a second time to an already-attached process (e.g.
    // clicking "Inject" again after the engine restarted and the pid's
    // existing IPC connection silently died -- Hook.init()'s own
    // ipc-already-set guard made *that part* a no-op, but nothing else
    // was guarded) registers a second, duplicate set of transformers and
    // retransforms classes that are already instrumented, risking
    // double-inserted hook calls or invalid bytecode. `Hook.init()`'s own
    // guard stays (defense in depth, cheap), but this is the one that
    // actually matters.
    private static final AtomicBoolean installed = new AtomicBoolean(false);

    public static void premain(String agentArgs, Instrumentation inst) {
        if (!installed.compareAndSet(false, true)) {
            System.err.println("[reflecthook-agent] already installed in this JVM -- ignoring repeat premain/agentmain call");
            return;
        }
        install(inst);
        // Confirmed live 2026-11-05: unlike the JSSE pair (only loaded
        // lazily on a real TLS handshake, well after premain runs),
        // `java.net.Socket$SocketInputStream`/`$SocketOutputStream` can
        // already be loaded by the time premain executes (something in
        // the JVM's own early bootstrap or this agent jar's own loading
        // touches `java.net.Socket`) -- `addTransformer` alone only
        // affects classes loaded *after* this point, so retransform
        // needs to run here too. Safe to retransform *both* pairs on
        // this path specifically: premain runs before the target
        // application's own code has executed at all, so neither pair
        // has had any chance to be exercised/JIT-warmed yet -- real,
        // repeated live testing never reproduced the handshake-breaking
        // bug here, only when retransforming a class that had *already*
        // seen real activity (see `agentmain`'s own doc for why that
        // path is restricted).
        // `SSLEngineImpl` rides along on this same unconditional-safe
        // premain path for now, out of caution rather than evidence of a
        // shared mechanism: it's still core JSSE TLS-record machinery
        // (unlike `DatagramSocket`, a wholly separate class), so until
        // dynamic attach is specifically tested against it, it's scoped
        // the same as the JSSE Socket pair -- premain only.
        //
        // Conscrypt's three classes ride along here too, same reasoning:
        // a genuinely different TLS implementation (BoringSSL-backed via
        // JNI, not JSSE), so there's no plausible shared mechanism with
        // the JSSE-specific bug above -- but also not specifically tested
        // under dynamic attach yet, so scoped premain-only out of the
        // same caution as `SSLEngineImpl`.
        //
        // BouncyCastle's own TlsInputStream/TlsOutputStream, and BCJSSE's
        // own pair (ProvSSLSocketDirect/Wrap's AppData streams, plus
        // ProvSSLEngine for the NIO path) ride along here too, same
        // caution: yet another genuinely different TLS implementation
        // (BC's own pure-Java stack, not JSSE/Conscrypt), untested under
        // dynamic attach.
        retransformAlreadyLoaded(
            inst, JSSE_INPUT, JSSE_OUTPUT, PLAIN_INPUT, PLAIN_OUTPUT, DATAGRAM_SOCKET, SSL_ENGINE_IMPL,
            CONSCRYPT_INPUT, CONSCRYPT_OUTPUT, CONSCRYPT_ENGINE, BC_INPUT, BC_OUTPUT,
            BC_JSSE_DIRECT_INPUT, BC_JSSE_DIRECT_OUTPUT, BC_JSSE_WRAP_INPUT, BC_JSSE_WRAP_OUTPUT, BC_JSSE_ENGINE
        );
    }

    public static void agentmain(String agentArgs, Instrumentation inst) {
        if (!installed.compareAndSet(false, true)) {
            System.err.println("[reflecthook-agent] already installed in this JVM -- ignoring repeat premain/agentmain call");
            return;
        }
        install(inst);
        // Dynamic attach to an *already-running* JVM -- confirmed live
        // 2026-11-05, extensively: retransforming `Socket$SocketOutputStream`/
        // `SocketInputStream` here (as opposed to on the `premain` path
        // above) reliably breaks any *new* TLS handshake made after this
        // point (a real, narrow HotSpot-level interaction between
        // retransformation and `SSLSocketOutputRecord`'s internal use of
        // that same class -- not a bug in this agent's own capture logic,
        // ruled out via a literal no-op transform that still reproduced
        // it). Already-established connections' ongoing application data
        // are completely unaffected either way. Deliberately scoped to
        // the JSSE pair only here, at the cost of never capturing
        // plain-socket traffic on a process attached to after the fact --
        // full coverage (both pairs, unconditionally safe) is available
        // by starting the target *with* `-javaagent:` from the beginning
        // instead (the `premain` path above).
        //
        // `DatagramSocket` is included here unconditionally, unlike the
        // TCP plain-socket pair -- it's a wholly unrelated class with no
        // JSSE/TLS involvement at all (UDP, connectionless), so there's
        // no plausible shared mechanism with the bug above. Confirmed
        // live 2026-11-06: retransforming it under dynamic attach, with
        // the blocking capture-and-decide round trip active, survived six
        // consecutive post-attach send/receive cycles with no corruption.
        retransformAlreadyLoaded(inst, JSSE_INPUT, JSSE_OUTPUT, DATAGRAM_SOCKET);
    }

    private static void retransformAlreadyLoaded(Instrumentation inst, String... targets) {
        if (!inst.isRetransformClassesSupported()) return;
        for (Class<?> c : inst.getAllLoadedClasses()) {
            String n = c.getName();
            for (String target : targets) {
                if (n.equals(target)) {
                    try {
                        inst.retransformClasses(c);
                    } catch (Throwable t) {
                        System.err.println("[reflecthook-agent] retransform failed for " + n + ": " + t);
                    }
                    break;
                }
            }
        }
    }

    private static void install(Instrumentation inst) {
        try {
            File self = new File(ReflectHookAgent.class.getProtectionDomain().getCodeSource().getLocation().toURI());
            inst.appendToBootstrapClassLoaderSearch(new JarFile(self));
        } catch (Exception e) {
            System.err.println("[reflecthook-agent] could not append self to bootstrap classloader search: " + e);
            return;
        }
        openJavaBasePackages(inst);
        Hook.init();
        inst.addTransformer(new SocketStreamTransformer(), inst.isRetransformClassesSupported());
        inst.addTransformer(new DatagramTransformer(), inst.isRetransformClassesSupported());
        inst.addTransformer(new NioSslEngineTransformer(), inst.isRetransformClassesSupported());
        System.err.println("[reflecthook-agent] installed");
    }

    /** {@code Hook.socketOf}'s reflective access to the owning-socket
     * field fails with {@code InaccessibleObjectException} otherwise --
     * confirmed live 2026-11-05, twice, for two different packages:
     * {@code java.base} exports both {@code sun.security.ssl} (not at
     * all, actually -- internal package, only reachable via this open)
     * and {@code java.net} (publicly, for normal API use) but doesn't
     * *open* either to an unnamed module by default in JDK 21 --
     * {@code exports} permits normal compiled access to public API,
     * {@code opens} is the separate, stronger permission
     * {@code setAccessible} on a private/package-private member (like
     * {@code SocketInputStream}'s {@code parent} field) needs, and
     * `java.net` being exported doesn't imply it's also opened. Opened
     * programmatically here via {@code Instrumentation}'s own
     * module-redefinition API specifically so attaching this agent is
     * just {@code -javaagent:reflecthook-agent.jar} -- no separate
     * {@code --add-opens} flags a user would have to remember to also
     * pass. */
    private static void openJavaBasePackages(Instrumentation inst) {
        Module javaBase = Object.class.getModule();
        Module self = Hook.class.getModule();
        Map<String, Set<Module>> extraOpens = new HashMap<>();
        extraOpens.put("sun.security.ssl", Collections.singleton(self));
        extraOpens.put("java.net", Collections.singleton(self));
        inst.redefineModule(javaBase, Collections.emptySet(), Collections.emptyMap(), extraOpens, Collections.emptySet(), Collections.emptyMap());
    }
}
