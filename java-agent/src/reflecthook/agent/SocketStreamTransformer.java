package reflecthook.agent;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.AdviceAdapter;

/**
 * Rewrites three pairs of stream classes' bytecode in place:
 * {@code sun.security.ssl.SSLSocketImpl$AppInputStream}/
 * {@code $AppOutputStream} (JSSE's real plaintext application-data
 * boundary, confirmed live 2026-11-05 against a real JDK 21
 * {@code SSLSocket} -- these classes' own {@code read}/{@code write}
 * methods, not the TLS record layer underneath them),
 * {@code java.net.Socket$SocketInputStream}/{@code $SocketOutputStream}
 * (plain, unencrypted socket I/O -- same session, same confirmation
 * method, since real-world apps not encrypting at all is exactly the
 * gap this project's native Winsock hooks already cover for non-Java
 * processes), and {@code org.conscrypt.ConscryptEngineSocket$
 * SSLInputStream}/{@code $SSLOutputStream} (Conscrypt's equivalent
 * plaintext boundary for apps that explicitly install it instead of
 * using JSSE -- confirmed live 2026-11-06 via reflection against the
 * real {@code conscrypt-openjdk-uber} artifact that this pair has the
 * exact same {@code read(byte[],int,int)}/{@code write(byte[],int,int)}/
 * {@code this$0} shape as the JSSE pair, so it reuses every advice class
 * below unchanged). Only the methods that are *actually implemented* in
 * each pair need instrumenting -- also confirmed live, not assumed:
 * {@code InputStream.read(byte[])}/{@code OutputStream.write(byte[])}
 * are inherited default implementations delegating to the 3-arg forms
 * below in every pair, covered transitively.
 */
public final class SocketStreamTransformer implements ClassFileTransformer {
    private static final String JSSE_INPUT = "sun/security/ssl/SSLSocketImpl$AppInputStream";
    private static final String JSSE_OUTPUT = "sun/security/ssl/SSLSocketImpl$AppOutputStream";
    private static final String PLAIN_INPUT = "java/net/Socket$SocketInputStream";
    private static final String PLAIN_OUTPUT = "java/net/Socket$SocketOutputStream";
    private static final String CONSCRYPT_INPUT = "org/conscrypt/ConscryptEngineSocket$SSLInputStream";
    private static final String CONSCRYPT_OUTPUT = "org/conscrypt/ConscryptEngineSocket$SSLOutputStream";
    // BouncyCastle's own native TLS API (org.bouncycastle.tls.*), not
    // BCJSSE -- see `Hook.socketOfBc`'s doc for why these need their own
    // connection-identity path, and why that's the only new code needed
    // here: confirmed via javap against the real bctls-jdk18on 1.78.1
    // jar that both classes have exactly the read([BII)I/read()I or
    // write([BII)V/write(I)V/close()V shape every advice class below
    // already handles -- unlike Conscrypt, BC's TlsOutputStream has no
    // separate write([B)V override, it genuinely delegates to the 3-arg
    // form via OutputStream's own default, so ConscryptWriteSingleArgAdvice
    // is deliberately NOT reused here.
    private static final String BC_INPUT = "org/bouncycastle/tls/TlsInputStream";
    private static final String BC_OUTPUT = "org/bouncycastle/tls/TlsOutputStream";
    // BCJSSE (BC's own JSSE *provider*, "BCJSSE") -- a genuinely
    // different hook point from BC_INPUT/BC_OUTPUT above (reached via
    // javax.net.ssl, not BC's own TlsClientProtocol/TlsServerProtocol
    // API), but the SAME underlying crypto implementation, so it shares
    // `source="Bc"` rather than getting its own `Source` variant -- same
    // "Source tags the implementation, not the embedding framework/API
    // surface" convention `BoringSsl` already uses across Electron/CEF/
    // uWebSockets.js. Two concrete Socket subclasses, not one: BCJSSE
    // picks `ProvSSLSocketDirect` when the app connects from scratch
    // (`SSLSocketFactory.createSocket(host, port)`) and
    // `ProvSSLSocketWrap` when it layers TLS onto an already-connected
    // Socket (`SSLSocketFactory.createSocket(Socket, host, port,
    // autoClose)`, the common STARTTLS-style pattern) -- confirmed via
    // javap against the real bctls-jdk18on jar that BOTH are real,
    // independently reachable classes, each with their own nested
    // `$AppDataInput`/`$AppDataOutput` pair of exactly the same
    // read/write/close shape as every other pair below. Unlike BC's own
    // native TlsInputStream/TlsOutputStream, these nested classes'
    // `this$0` field IS directly a `Socket` (via `ProvSSLSocketBase
    // extends SSLSocket`) -- `Hook.socketOfBc` tries the plain
    // `this$0`-based resolution first for exactly this reason, before
    // falling back to BC-native's own `handler`-chain.
    private static final String BC_JSSE_DIRECT_INPUT = "org/bouncycastle/jsse/provider/ProvSSLSocketDirect$AppDataInput";
    private static final String BC_JSSE_DIRECT_OUTPUT = "org/bouncycastle/jsse/provider/ProvSSLSocketDirect$AppDataOutput";
    private static final String BC_JSSE_WRAP_INPUT = "org/bouncycastle/jsse/provider/ProvSSLSocketWrap$AppDataInput";
    private static final String BC_JSSE_WRAP_OUTPUT = "org/bouncycastle/jsse/provider/ProvSSLSocketWrap$AppDataOutput";
    private static final String HOOK = "reflecthook/agent/Hook";

    @Override
    public byte[] transform(
            ClassLoader loader, String className, Class<?> classBeingRedefined, ProtectionDomain protectionDomain, byte[] classfileBuffer) {
        if (className == null) return null;
        String source;
        boolean isInput;
        if (className.equals(JSSE_INPUT)) {
            source = "Jsse";
            isInput = true;
        } else if (className.equals(JSSE_OUTPUT)) {
            source = "Jsse";
            isInput = false;
        } else if (className.equals(PLAIN_INPUT)) {
            source = "PlainSocket";
            isInput = true;
        } else if (className.equals(PLAIN_OUTPUT)) {
            source = "PlainSocket";
            isInput = false;
        } else if (className.equals(CONSCRYPT_INPUT)) {
            source = "Conscrypt";
            isInput = true;
        } else if (className.equals(CONSCRYPT_OUTPUT)) {
            source = "Conscrypt";
            isInput = false;
        } else if (className.equals(BC_INPUT)) {
            source = "Bc";
            isInput = true;
        } else if (className.equals(BC_OUTPUT)) {
            source = "Bc";
            isInput = false;
        } else if (className.equals(BC_JSSE_DIRECT_INPUT) || className.equals(BC_JSSE_WRAP_INPUT)) {
            source = "Bc";
            isInput = true;
        } else if (className.equals(BC_JSSE_DIRECT_OUTPUT) || className.equals(BC_JSSE_WRAP_OUTPUT)) {
            source = "Bc";
            isInput = false;
        } else {
            return null;
        }
        try {
            ClassReader reader = new ClassReader(classfileBuffer);
            // COMPUTE_FRAMES, not just COMPUTE_MAXS: confirmed live
            // 2026-11-06 that COMPUTE_MAXS's stack-map-frame *patching*
            // (as opposed to full recomputation) breaks on methods with a
            // more complex exception-handler layout than the JSSE targets
            // originally tested here have -- `org.conscrypt.
            // ConscryptEngineSocket$SSLInputStream.read()`'s real
            // bytecode threw `VerifyError: Stack map does not match the
            // one at exception handler` with COMPUTE_MAXS, gone entirely
            // with COMPUTE_FRAMES. Previously untested because nothing
            // hooked here needed it; COMPUTE_FRAMES is the robust choice
            // regardless of a target method's structure, so worth using
            // unconditionally now rather than re-diagnosing per class.
            ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_FRAMES);
            // EXPAND_FRAMES required: AdviceAdapter's LocalVariablesSorter
            // (used here via `newLocal`) only accepts expanded stack-map
            // frames, not the compressed deltas a plain `accept(v, 0)`
            // would otherwise hand it -- confirmed live, this throws
            // IllegalArgumentException without it.
            reader.accept(new StreamClassVisitor(writer, isInput, source), ClassReader.EXPAND_FRAMES);
            System.err.println("[reflecthook-agent] instrumented " + className + " (source=" + source + ")");
            return writer.toByteArray();
        } catch (Throwable t) {
            // Never a hard failure: an un-instrumented class just means
            // this one connection's traffic isn't captured, not a broken
            // JVM -- matches the fail-open philosophy every hook in this
            // project already uses.
            System.err.println("[reflecthook-agent] failed to instrument " + className + ": " + t);
            return null;
        }
    }

    private static final class StreamClassVisitor extends ClassVisitor {
        private final boolean isInput;
        private final String source;

        StreamClassVisitor(ClassVisitor cv, boolean isInput, String source) {
            super(Opcodes.ASM9, cv);
            this.isInput = isInput;
            this.source = source;
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);
            if (mv == null) return null;
            if (isInput) {
                if (name.equals("read") && descriptor.equals("([BII)I")) return new ReadArrayAdvice(mv, access, name, descriptor, source);
                if (name.equals("read") && descriptor.equals("()I")) return new ReadByteAdvice(mv, access, name, descriptor, source);
                if (name.equals("close") && descriptor.equals("()V")) return new CloseAdvice(mv, access, name, descriptor);
            } else {
                if (name.equals("write") && descriptor.equals("([BII)V")) return new WriteArrayAdvice(mv, access, name, descriptor, source);
                if (name.equals("write") && descriptor.equals("(I)V")) return new WriteByteAdvice(mv, access, name, descriptor, source);
                // Conscrypt-only: its SSLOutputStream declares its own
                // write(byte[]) that bypasses write(byte[],int,int)
                // entirely (confirmed live 2026-11-06 -- WriteArrayAdvice's
                // hook never fires at all for Conscrypt's classic-socket
                // writes, even on successful ones), unlike JSSE/plain
                // Socket, which both just inherit OutputStream's default
                // write(byte[]) delegating down to the 3-arg form (see this
                // class' own doc comment). Edited here, at the plain-byte[]
                // level, a grown/shrunk edit needs no buffer-capacity
                // juggling at all -- see Hook.beforeWriteSingleArg's doc
                // for why this is also the *only* place such an edit can
                // actually work for Conscrypt, not just the simplest one.
                if ("Conscrypt".equals(source) && name.equals("write") && descriptor.equals("([B)V")) {
                    return new ConscryptWriteSingleArgAdvice(mv, access, name, descriptor, source);
                }
                if (name.equals("close") && descriptor.equals("()V")) return new CloseAdvice(mv, access, name, descriptor);
            }
            return mv;
        }
    }

    /** {@code int read(byte[] b, int off, int len)} -- captured *after*
     * the real read (using its real return value, the bytes actually
     * read), then blocks for the engine's decision and replaces the
     * value about to be returned with {@code Hook.afterRead}'s result --
     * real interception, not just capture: an edit/drop here is what the
     * application thread actually sees as having been "read." */
    private static final class ReadArrayAdvice extends AdviceAdapter {
        private final String source;

        ReadArrayAdvice(MethodVisitor mv, int access, String name, String descriptor, String source) {
            super(Opcodes.ASM9, mv, access, name, descriptor);
            this.source = source;
        }

        @Override
        protected void onMethodExit(int opcode) {
            if (opcode != Opcodes.IRETURN) return;
            // Stack: [n]. Consume it (not dup -- afterRead's own return
            // value replaces it entirely, there's no "forward the
            // original unconditionally" path left at this call site).
            int tmp = newLocal(Type.INT_TYPE);
            storeLocal(tmp);
            loadThis();
            loadArg(0); // buf
            loadArg(1); // off
            loadArg(2); // cap -- the caller's original requested len, an
                        // edit may grow up to this, not just up to n
            loadLocal(tmp); // n -- bytes the real read actually produced
            visitLdcInsn(source);
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "afterRead", "(Ljava/lang/Object;[BIIILjava/lang/String;)I", false);
            // Stack: [newN] -- exactly what the real IRETURN needs.
        }
    }

    /** {@code int read()} -- the single-byte form. */
    private static final class ReadByteAdvice extends AdviceAdapter {
        private final String source;

        ReadByteAdvice(MethodVisitor mv, int access, String name, String descriptor, String source) {
            super(Opcodes.ASM9, mv, access, name, descriptor);
            this.source = source;
        }

        @Override
        protected void onMethodExit(int opcode) {
            if (opcode != Opcodes.IRETURN) return;
            int tmp = newLocal(Type.INT_TYPE);
            storeLocal(tmp);
            loadThis();
            loadLocal(tmp);
            visitLdcInsn(source);
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "afterReadByte", "(Ljava/lang/Object;ILjava/lang/String;)I", false);
        }
    }

    /** {@code void write(byte[] b, int off, int len)} -- calls
     * {@code Hook.beforeWrite} *before* the real write and replaces this
     * call's own {@code b}/{@code off}/{@code len} locals (plain JVM
     * local-variable slots, reassignable mid-method like any other
     * variable) with whatever it returns, so the real write body that
     * follows actually writes the decided bytes, not the original ones. */
    private static final class WriteArrayAdvice extends AdviceAdapter {
        private final String source;

        WriteArrayAdvice(MethodVisitor mv, int access, String name, String descriptor, String source) {
            super(Opcodes.ASM9, mv, access, name, descriptor);
            this.source = source;
        }

        @Override
        protected void onMethodEnter() {
            loadThis();
            loadArg(0);
            loadArg(1);
            loadArg(2);
            visitLdcInsn(source);
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "beforeWrite", "(Ljava/lang/Object;[BIILjava/lang/String;)[B", false);
            int edited = newLocal(Type.getType(byte[].class));
            storeLocal(edited);
            loadLocal(edited);
            storeArg(0); // b = the decided bytes
            push(0);
            storeArg(1); // off = 0 (the decided array is already exactly sized)
            loadLocal(edited);
            arrayLength();
            storeArg(2); // len = edited.length
        }
    }

    /** Conscrypt-only: {@code void write(byte[] b)} -- see the dispatch
     * site's own comment for why this exists at all (Conscrypt's
     * {@code SSLOutputStream} doesn't delegate this to the 3-arg form
     * the way every other instrumented class does). Structurally
     * identical to {@link WriteArrayAdvice} (swap in {@code
     * Hook.beforeWriteSingleArg}'s decided bytes before the real body
     * runs), plus an {@code onMethodExit} clearing {@link
     * Hook#suppressWrapForClassicWrite} -- set around this call so the
     * {@code ConscryptEngine.wrap()} call this method's own real body
     * makes internally (confirmed live 2026-11-06: Conscrypt's classic
     * socket is built on {@code wrap()}/{@code unwrap()}, unlike JSSE's,
     * which has a wholly separate internal implementation) doesn't
     * *also* run its own decision round-trip for bytes that were
     * already decided once here -- see {@code Hook.beforeWrap}'s doc
     * for the deeper reason a *second* decision point can't just apply
     * the same edit again: {@code wrap()}'s own caller-side byte-count
     * check is computed from this method's original, pre-edit {@code b}
     * before any wrap() call happens, so edits of any length only work
     * if applied here, before that length is ever read. */
    private static final class ConscryptWriteSingleArgAdvice extends AdviceAdapter {
        private final String source;

        ConscryptWriteSingleArgAdvice(MethodVisitor mv, int access, String name, String descriptor, String source) {
            super(Opcodes.ASM9, mv, access, name, descriptor);
            this.source = source;
        }

        @Override
        protected void onMethodEnter() {
            loadThis();
            loadArg(0); // b
            visitLdcInsn(source);
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "beforeWriteSingleArg", "(Ljava/lang/Object;[BLjava/lang/String;)[B", false);
            storeArg(0); // b = the decided bytes, any length
        }

        @Override
        protected void onMethodExit(int opcode) {
            if (opcode != Opcodes.RETURN) return;
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "afterWriteSingleArg", "()V", false);
        }
    }

    /** {@code void write(int b)} -- the single-byte form. */
    private static final class WriteByteAdvice extends AdviceAdapter {
        private final String source;

        WriteByteAdvice(MethodVisitor mv, int access, String name, String descriptor, String source) {
            super(Opcodes.ASM9, mv, access, name, descriptor);
            this.source = source;
        }

        @Override
        protected void onMethodEnter() {
            loadThis();
            loadArg(0);
            visitLdcInsn(source);
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "beforeWriteByte", "(Ljava/lang/Object;ILjava/lang/String;)I", false);
            storeArg(0);
        }
    }

    /** {@code void close()} on any of the four classes -- connection-
     * teardown signal, same role {@code SSL_free}/{@code ~QuicFramer()}
     * play elsewhere. Source-agnostic (just drops the connection from
     * {@code Hook}'s tracking map), so no {@code source} needed here. */
    private static final class CloseAdvice extends AdviceAdapter {
        CloseAdvice(MethodVisitor mv, int access, String name, String descriptor) {
            super(Opcodes.ASM9, mv, access, name, descriptor);
        }

        @Override
        protected void onMethodEnter() {
            loadThis();
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "onStreamClosed", "(Ljava/lang/Object;)V", false);
        }
    }

}
