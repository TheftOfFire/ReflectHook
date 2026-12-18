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
 * Rewrites two classes' bytecode, both the NIO TLS entry point for their
 * respective TLS stack -- structurally quite different from the blocking
 * {@code SSLSocket} pair {@link SocketStreamTransformer} covers.
 * {@code SSLEngine} (the shared public contract both implement) is a
 * pure, I/O-free wrap/unwrap buffer transform; the application (or
 * framework -- Netty, Vert.x, Jetty's NIO connector, Java's own async
 * {@code HttpClient}) owns a {@code SocketChannel} separately and glues
 * the two together itself, differently per library.
 *
 * <p>{@code sun.security.ssl.SSLEngineImpl} (JSSE). Confirmed live
 * 2026-11-06 via reflection: the real implementation class only ever
 * declares the fully-general scatter/gather array-of-buffers overloads --
 * {@code wrap(ByteBuffer[],int,int,ByteBuffer)} and
 * {@code unwrap(ByteBuffer,ByteBuffer[],int,int)} (plus a doubly-array
 * {@code wrap}/{@code unwrap} pair this agent doesn't target yet) -- the
 * convenience single-buffer methods on the public abstract
 * {@code SSLEngine} class are concrete (non-abstract) delegates down to
 * these same two, so hooking just these two covers every call shape
 * ordinary application code uses. True multi-buffer scatter/gather
 * (more than one source/destination buffer in one call) is fully handled
 * too -- confirmed live 2026-11-06 this isn't a hypothetical:
 * {@code java.net.http.HttpClient}'s own HTTP/2 request path calls
 * {@code wrap} with 4 source buffers in a single call.
 *
 * <p>{@code org.conscrypt.ConscryptEngine} (Conscrypt, for apps that
 * explicitly install it instead of using JSSE). Confirmed live
 * 2026-11-06 via reflection against the real {@code conscrypt-openjdk-
 * uber} artifact: this is the real class {@code SSLEngine.createSSLEngine}
 * hands back under the hood (via a thin {@code Java8EngineWrapper}
 * delegate), and it declares {@code wrap}/{@code unwrap} overloads with
 * byte-for-byte identical descriptors to JSSE's own -- same target
 * method shapes, same advice classes, just a different concrete class
 * name and {@code Source} label.
 */
public final class NioSslEngineTransformer implements ClassFileTransformer {
    private static final String JSSE_TARGET = "sun/security/ssl/SSLEngineImpl";
    private static final String CONSCRYPT_TARGET = "org/conscrypt/ConscryptEngine";
    // BCJSSE's own SSLEngine, confirmed via javap against the real
    // bctls-jdk18on jar to declare byte-for-byte identical wrap/unwrap
    // descriptors to JSSE's own SSLEngineImpl -- same target method
    // shapes, same advice classes below, just a different concrete class
    // name. Shares `source="Bc"` with BC's other hook points (same
    // underlying crypto implementation, see SocketStreamTransformer's
    // own BC_JSSE_* constants for the fuller "Source tags the
    // implementation" reasoning).
    private static final String BC_JSSE_TARGET = "org/bouncycastle/jsse/provider/ProvSSLEngine";
    private static final String HOOK = "reflecthook/agent/Hook";
    private static final String WRAP_DESC = "([Ljava/nio/ByteBuffer;IILjava/nio/ByteBuffer;)Ljavax/net/ssl/SSLEngineResult;";
    private static final String UNWRAP_DESC = "(Ljava/nio/ByteBuffer;[Ljava/nio/ByteBuffer;II)Ljavax/net/ssl/SSLEngineResult;";

    @Override
    public byte[] transform(
            ClassLoader loader, String className, Class<?> classBeingRedefined, ProtectionDomain protectionDomain, byte[] classfileBuffer) {
        String source;
        if (JSSE_TARGET.equals(className)) {
            source = "Jsse";
        } else if (CONSCRYPT_TARGET.equals(className)) {
            source = "Conscrypt";
        } else if (BC_JSSE_TARGET.equals(className)) {
            source = "Bc";
        } else {
            return null;
        }
        try {
            ClassReader reader = new ClassReader(classfileBuffer);
            // COMPUTE_MAXS, not COMPUTE_FRAMES: tried COMPUTE_FRAMES here
            // pre-emptively (mirroring SocketStreamTransformer's own
            // fix for a *different*, confirmed VerifyError on Conscrypt's
            // stream class), but it hung the target JVM outright --
            // confirmed live 2026-11-06, a known ASM gotcha: COMPUTE_FRAMES'
            // default `getCommonSuperClass` resolves referenced types via
            // `Class.forName`, which can deadlock when called from
            // *inside* a `ClassFileTransformer` mid-class-load (resolving
            // a type that's itself still being defined). `wrap`/`unwrap`
            // on both SSLEngineImpl and ConscryptEngine have never shown
            // the frame-patching bug COMPUTE_MAXS had on the stream class,
            // so there's no evidence they need COMPUTE_FRAMES at all --
            // reverted here rather than chasing a fix for a problem not
            // actually observed at this hook point.
            ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
            reader.accept(new Visitor(writer, source), ClassReader.EXPAND_FRAMES);
            System.err.println("[reflecthook-agent] instrumented " + className + " (source=" + source + ")");
            return writer.toByteArray();
        } catch (Throwable t) {
            System.err.println("[reflecthook-agent] failed to instrument " + className + ": " + t);
            return null;
        }
    }

    private static final class Visitor extends ClassVisitor {
        private final String source;

        Visitor(ClassVisitor cv, String source) {
            super(Opcodes.ASM9, cv);
            this.source = source;
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);
            if (mv == null) return null;
            if (name.equals("wrap") && descriptor.equals(WRAP_DESC)) return new WrapAdvice(mv, access, name, descriptor, source);
            if (name.equals("unwrap") && descriptor.equals(UNWRAP_DESC)) return new UnwrapAdvice(mv, access, name, descriptor, source);
            return mv;
        }
    }

    /** Before the real {@code wrap} -- {@code Hook.beforeWrap} reads
     * whatever's currently available across *all* of
     * {@code srcs[offset..offset+length)} (gather) and applies an edit
     * of any length in place (via {@code Hook.applyMultiBufferEdit})
     * before the real call proceeds. Unlike {@code SocketStreamTransformer
     * .WriteArrayAdvice}'s approach for the blocking-stream case (swap in
     * a whole new `byte[]` via a local-variable slot), the edit here
     * happens *inside* the same buffer objects the real call will read
     * from -- required, not just simpler: the caller tracks an ongoing
     * position on these exact objects across calls, so swapped-in
     * objects would desync that bookkeeping. No per-buffer bookkeeping
     * is needed in the bytecode itself here -- `srcs`/`offset`/`length`
     * are passed straight through and `Hook.beforeWrap` does the actual
     * multi-buffer walk in Java. A grown edit that doesn't fit even at
     * `srcs`' own full real capacity fails open there (forwards the
     * original bytes) rather than attempt anything at this level --
     * confirmed live 2026-11-06 growing *this* call's own gather set
     * can't actually work: Conscrypt's classic-socket caller computes
     * its own expected consumed-byte count from the pre-edit length
     * *before* ever calling wrap(), so no rewrite of wrap()'s own
     * arguments can satisfy it. See `SocketStreamTransformer
     * .ConscryptWriteSingleArgAdvice` for where that case is actually
     * handled instead (one level up, before that length is ever read). */
    private static final class WrapAdvice extends AdviceAdapter {
        private final String source;

        WrapAdvice(MethodVisitor mv, int access, String name, String descriptor, String source) {
            super(Opcodes.ASM9, mv, access, name, descriptor);
            this.source = source;
        }

        @Override
        protected void onMethodEnter() {
            loadThis();
            loadArg(0); // srcs
            loadArg(1); // offset
            loadArg(2); // length
            visitLdcInsn(source);
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "beforeWrap", "(Ljava/lang/Object;[Ljava/nio/ByteBuffer;IILjava/lang/String;)V", false);
        }
    }

    /** After the real {@code unwrap} -- {@code dsts[offset..offset+
     * length)} already hold real plaintext, possibly scattered unevenly
     * across them. {@code onMethodEnter} records each target buffer's
     * starting position (via {@code Hook.captureStartPositions} -- done
     * in Java, not a hand-rolled bytecode loop, since the array is
     * variable-length per call); {@code onMethodExit} hands the whole
     * {@code dsts} array plus those recorded positions to
     * {@code Hook.afterUnwrap}, which works out each buffer's individual
     * share (current position minus recorded start) and applies an edit
     * of any length in place before this method actually returns to its
     * own caller. Doesn't need the {@code SSLEngineResult} at all --
     * each buffer's own position delta is a more precise, directly-
     * observed source of "how much did this specific buffer get" than
     * trusting the result's single combined {@code bytesProduced()}. */
    private static final class UnwrapAdvice extends AdviceAdapter {
        private final String source;
        private int startPositionsLocal;

        UnwrapAdvice(MethodVisitor mv, int access, String name, String descriptor, String source) {
            super(Opcodes.ASM9, mv, access, name, descriptor);
            this.source = source;
        }

        @Override
        protected void onMethodEnter() {
            loadArg(1); // dsts
            loadArg(2); // offset
            loadArg(3); // length
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "captureStartPositions", "([Ljava/nio/ByteBuffer;II)[I", false);
            startPositionsLocal = newLocal(Type.getType("[I"));
            storeLocal(startPositionsLocal);
        }

        @Override
        protected void onMethodExit(int opcode) {
            if (opcode != Opcodes.ARETURN) return;
            // Stack: [result] -- left untouched; nothing here needs it.
            loadThis();
            loadArg(1); // dsts
            loadArg(2); // offset
            loadArg(3); // length
            loadLocal(startPositionsLocal);
            visitLdcInsn(source);
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "afterUnwrap", "(Ljava/lang/Object;[Ljava/nio/ByteBuffer;II[ILjava/lang/String;)V", false);
        }
    }
}
