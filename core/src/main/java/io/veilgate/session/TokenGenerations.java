package io.veilgate.session;

import java.util.ArrayList;
import java.util.List;

import io.veilgate.config.VeilgateProperties;
import io.veilgate.config.VeilgateTokenProvider;

/**
 * Token rotation. While clients move from one token to the next, the server accepts the current
 * token and up to four previous ones: a handshake stores one key set per token, the current one
 * under the session id and the n-th previous one under {@code sid~n}, and the client's first record
 * shows which token it holds.
 */
public final class TokenGenerations {
    /** Previous tokens used at most. */
    public static final int MAX_PREVIOUS = 4;

    private TokenGenerations() {}

    /** The current token followed by the configured previous ones, without duplicates. */
    public static List<String> tokens(VeilgateTokenProvider current, VeilgateProperties props) {
        List<String> out = new ArrayList<>();
        out.add(current.token());
        List<String> previous = props.getPreviousTokens();
        if (previous != null) {
            for (String t : previous) {
                if (t != null && !t.isBlank() && !out.contains(t) && out.size() <= MAX_PREVIOUS) out.add(t);
            }
        }
        return out;
    }

    /** Store key of the key set derived from the n-th token (0 = the current one). */
    public static String key(String sid, int n) { return n == 0 ? sid : sid + "~" + n; }

    /** How many store keys a session may have: 1 without rotation. */
    public static int generations(VeilgateProperties props) {
        List<String> previous = props.getPreviousTokens();
        return previous == null || previous.isEmpty() ? 1 : 1 + MAX_PREVIOUS;
    }
}
