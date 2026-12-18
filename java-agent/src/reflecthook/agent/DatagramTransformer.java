package reflecthook.agent;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.AdviceAdapter;

/**
 * Rewrites {@code java.net.DatagramSocket}'s bytecode -- confirmed live
 * 2026-11-06 via reflection that {@code send(DatagramPacket)}/
 * {@code receive(DatagramPacket)} are plain public instance methods
 * declared directly on this class (unlike TCP's {@code Socket}, there's
 * no separate inner stream-class pair to find, and no reflection needed
 * to reach an owning-socket field -- the socket instance *is* {@code
 * this}). Both methods are {@code void}, communicating their result by
 * mutating the {@code DatagramPacket} argument in place, so {@link Hook}'s
 * UDP methods apply an edit the same way: calling {@code setData} on that
 * same object, directly, no local-variable/return-value rewriting
 * needed -- simpler than {@link SocketStreamTransformer}'s stream advice.
 *
 * <p>{@code java.net.DatagramSocket} is a normal, always-exported public
 * API class -- no bootstrap-classloader or module-opening dance needed,
 * unlike the JSSE pair.
 */
public final class DatagramTransformer implements ClassFileTransformer {
    private static final String TARGET = "java/net/DatagramSocket";
    private static final String HOOK = "reflecthook/agent/Hook";
    private static final String SOURCE = "PlainSocket";

    @Override
    public byte[] transform(
            ClassLoader loader, String className, Class<?> classBeingRedefined, ProtectionDomain protectionDomain, byte[] classfileBuffer) {
        if (!TARGET.equals(className)) return null;
        try {
            ClassReader reader = new ClassReader(classfileBuffer);
            ClassWriter writer = new ClassWriter(reader, ClassWriter.COMPUTE_MAXS);
            reader.accept(new Visitor(writer), ClassReader.EXPAND_FRAMES);
            System.err.println("[reflecthook-agent] instrumented " + className + " (source=" + SOURCE + ")");
            return writer.toByteArray();
        } catch (Throwable t) {
            System.err.println("[reflecthook-agent] failed to instrument " + className + ": " + t);
            return null;
        }
    }

    private static final class Visitor extends ClassVisitor {
        Visitor(ClassVisitor cv) {
            super(Opcodes.ASM9, cv);
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
            MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);
            if (mv == null) return null;
            if (name.equals("send") && descriptor.equals("(Ljava/net/DatagramPacket;)V")) {
                return new SendAdvice(mv, access, name, descriptor);
            }
            if (name.equals("receive") && descriptor.equals("(Ljava/net/DatagramPacket;)V")) {
                return new ReceiveAdvice(mv, access, name, descriptor);
            }
            if (name.equals("close") && descriptor.equals("()V")) {
                return new CloseAdvice(mv, access, name, descriptor);
            }
            return mv;
        }
    }

    /** Before the real {@code send} -- {@code Hook.beforeDatagramSend}
     * mutates the packet argument in place if the engine decided to
     * change it, so the real send body (which runs right after) picks up
     * the edit by just reading the same object again. */
    private static final class SendAdvice extends AdviceAdapter {
        SendAdvice(MethodVisitor mv, int access, String name, String descriptor) {
            super(Opcodes.ASM9, mv, access, name, descriptor);
        }

        @Override
        protected void onMethodEnter() {
            loadThis();
            loadArg(0);
            visitLdcInsn(SOURCE);
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "beforeDatagramSend", "(Ljava/net/DatagramSocket;Ljava/net/DatagramPacket;Ljava/lang/String;)V", false);
        }
    }

    /** After the real {@code receive} -- the packet already holds the
     * real datagram; {@code Hook.afterDatagramReceive} overwrites it in
     * place before this method actually returns to its own caller. */
    private static final class ReceiveAdvice extends AdviceAdapter {
        ReceiveAdvice(MethodVisitor mv, int access, String name, String descriptor) {
            super(Opcodes.ASM9, mv, access, name, descriptor);
        }

        @Override
        protected void onMethodExit(int opcode) {
            if (opcode != Opcodes.RETURN) return;
            loadThis();
            loadArg(0);
            visitLdcInsn(SOURCE);
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "afterDatagramReceive", "(Ljava/net/DatagramSocket;Ljava/net/DatagramPacket;Ljava/lang/String;)V", false);
        }
    }

    private static final class CloseAdvice extends AdviceAdapter {
        CloseAdvice(MethodVisitor mv, int access, String name, String descriptor) {
            super(Opcodes.ASM9, mv, access, name, descriptor);
        }

        @Override
        protected void onMethodEnter() {
            loadThis();
            visitMethodInsn(Opcodes.INVOKESTATIC, HOOK, "onDatagramSocketClosed", "(Ljava/net/DatagramSocket;)V", false);
        }
    }
}
