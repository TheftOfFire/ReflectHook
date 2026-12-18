package reflecthook.agent;

import com.sun.tools.attach.VirtualMachine;
import java.io.File;

/**
 * Dynamic-attach entry point -- the Java-world equivalent of hookcore's
 * DLL injection, invoked by ReflectHook's own engine as
 * {@code java -jar reflecthook-agent.jar <pid>} rather than requiring a
 * separate jar or a user running this by hand (confirmed working this
 * way via a throwaway test driver in an earlier session; this is that
 * same logic, formalized and bundled into the one jar everything else
 * already lives in, locating its own path automatically instead of
 * taking it as a second argument).
 *
 * <p>Deliberately retransforms the JSSE pair only (see
 * {@link ReflectHookAgent#agentmain}'s own doc) -- dynamic attach to an
 * already-running JVM and retransforming {@code java.net.Socket}'s
 * stream classes was confirmed live (2026-11-05, extensively) to break
 * any *new* TLS handshake made afterward. Full plain-socket coverage is
 * only available by launching the target *with* this jar as
 * {@code -javaagent:} from the start, never by attaching after the
 * fact.
 */
public final class Attacher {
    public static void main(String[] args) {
        if (args.length != 1) {
            System.err.println("usage: java -jar reflecthook-agent.jar <pid>");
            System.exit(2);
        }
        String pid = args[0];
        String selfPath;
        try {
            selfPath = new File(Attacher.class.getProtectionDomain().getCodeSource().getLocation().toURI()).getAbsolutePath();
        } catch (Exception e) {
            System.err.println("[attacher] could not determine this jar's own path: " + e);
            System.exit(1);
            return;
        }
        try {
            VirtualMachine vm = VirtualMachine.attach(pid);
            try {
                vm.loadAgent(selfPath);
            } finally {
                vm.detach();
            }
            System.out.println("[attacher] attached to pid " + pid);
        } catch (Exception e) {
            System.err.println("[attacher] attach failed for pid " + pid + ": " + e);
            System.exit(1);
        }
    }
}
