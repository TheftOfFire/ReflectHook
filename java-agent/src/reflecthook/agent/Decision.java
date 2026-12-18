package reflecthook.agent;

/** Java counterpart to {@code shared::InterceptDecision} -- what the
 * engine sends back for one reported chunk. */
sealed interface Decision {
    record Forward(byte[] bytes) implements Decision {}
    record Drop() implements Decision {}
}
