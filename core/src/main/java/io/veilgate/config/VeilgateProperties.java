package io.veilgate.config;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** {@code veilgate.*} settings. */
@ConfigurationProperties(prefix = "veilgate")
public class VeilgateProperties {

    public enum Store { MEMORY, REDIS }

    /** Turn the tunnel on or off, e.g. per profile: with false there are no endpoints and protected paths are not enforced. */
    private boolean enabled = true;
    /** Shared access token. Never sent over the wire: it salts the key schedule, so a client with a different token cannot open the tunnel. */
    private String token;
    /** Where the tunnel endpoints live: {base-path}{open-path} and {base-path}{call-path}. */
    private String basePath = "/pq";
    /** Plaintext handshake ("open") path segment, appended to {@code basePath}. Client and server must match. */
    private String openPath = "/open";
    /** Encrypted call path segment, appended to {@code basePath}. Client and server must match. */
    private String callPath = "/call";
    /** Request header that carries the session id on a call. Compared case-insensitively. Client and server must match. */
    private String sessionHeader = "";
    /** false = the tunnel endpoints answer errors with a status and no body. */
    private boolean errorCodes = true;
    /**
     * false = the restored request has only Host and the headers sent inside the record; cookies
     * and every other header of the outer request are dropped.
     */
    private boolean inheritHeaders = true;
    /**
     * Patterns of paths whose responses are compressed before they are sealed. Not for responses
     * that mix a secret with input an attacker can choose.
     */
    private java.util.List<String> compress = new java.util.ArrayList<>();
    /** Minimum NIST security level a client must negotiate: 3 (hybrid-768) or 5 (hybrid-1024). */
    private int minLevel = 3;
    /** memory = single instance; redis = shared by all gateway instances. */
    private Store sessionStore = Store.MEMORY;
    /** Idle lifetime of an authenticated session. */
    private Duration sessionTtl = Duration.ofHours(24);
    /** Lifetime of a session that has handshaken but not yet sent a valid record. */
    private Duration pendingTtl = Duration.ofSeconds(60);
    /** Replay window: counters remembered per session before the lower half is dropped. */
    private int seenMax = 1024;
    /** Largest accepted tunnel request body, in bytes. */
    private int maxBodySize = 1024 * 1024;
    /**
     * Path patterns (e.g. /auth/**, /payments/**) that are only reachable through the tunnel. A plain
     * request to one of them is rejected with 403 tunnel_required. Empty = the tunnel is optional everywhere.
     */
    private List<String> protectedPaths = new ArrayList<>();
    /**
     * Tokens that are still accepted while clients move to the current one (token rotation), newest
     * first. At most four are used. Remove a token once no client holds it any more.
     */
    private List<String> previousTokens = new ArrayList<>();
    /**
     * Pad the plaintext of response records to a multiple of this many bytes, so the length of a record
     * shows only which block the response falls in. 0 turns padding off.
     */
    private int pad = 256;
    /**
     * Response headers of the application that stay on the outer response. Every other header travels
     * inside the record. Set-Cookie is kept outside by default because a browser stores a cookie only
     * from a real response header; set this to an empty list when the application does not use cookies.
     */
    private List<String> outerHeaders = new ArrayList<>(List.of("Set-Cookie"));
    /** A session ends this long after its handshake, however busy it is; the client then handshakes again. 0 = no limit. */
    private Duration maxLifetime = Duration.ofHours(24);
    /** In-memory store: sessions that may wait for their first record at once; beyond it the oldest is dropped. 0 = no limit. */
    private int maxPending = 10_000;
    /** WebSocket path segment, appended to {@code basePath}. Client and server must match. */
    private String wsPath = "/ws";
    private final HandshakeLimit handshakeLimit = new HandshakeLimit();
    private final Ws ws = new Ws();
    private final Lockout lockout = new Lockout();
    private final Cors cors = new Cors();
    private final Redis redis = new Redis();
    private final Servlet servlet = new Servlet();
    private final Fields fields = new Fields();

    /**
     * JSON field names of the plaintext {@code /open} handshake (request, response and the 426 body).
     * They change only how the handshake looks on the wire; client and server must agree. They do not
     * apply to the encrypted records, to the {@code error} key, or to any error-code strings.
     */
    public static class Fields {
        /** Protocol version field (request and response). Its value stays {@code 1}; only the name is configurable. */
        private String v = "v";
        /** Offered suite ids, an array in the request. */
        private String suites = "suites";
        /** Chosen suite id (response and 426 body). */
        private String suite = "suite";
        /** Base64 client public key (request). */
        private String pk = "pk";
        /** Session id (response). */
        private String sid = "sid";
        /** Base64 KEM ciphertext (response). */
        private String ct = "ct";

        public String getV() { return v; }
        public void setV(String v) { this.v = v; }
        public String getSuites() { return suites; }
        public void setSuites(String suites) { this.suites = suites; }
        public String getSuite() { return suite; }
        public void setSuite(String suite) { this.suite = suite; }
        public String getPk() { return pk; }
        public void setPk(String pk) { this.pk = pk; }
        public String getSid() { return sid; }
        public void setSid(String sid) { this.sid = sid; }
        public String getCt() { return ct; }
        public void setCt(String ct) { this.ct = ct; }
    }

    public static class HandshakeLimit {
        /** Handshakes answered per client and window before 429 rate_limited. 0 disables the limit. */
        private int max = 120;
        /** The window in which handshakes are counted. */
        private Duration window = Duration.ofMinutes(1);

        public int getMax() { return max; }
        public void setMax(int max) { this.max = max; }
        public Duration getWindow() { return window; }
        public void setWindow(Duration window) { this.window = window; }
    }

    public static class Ws {
        /** Serve WebSockets through the tunnel at {base-path}{ws-path}. */
        private boolean enabled = true;
        /**
         * Where the application's WebSocket endpoints listen, e.g. ws://127.0.0.1:8080. Empty (default):
         * this server itself, over loopback, on the port the request arrived at.
         */
        private String upstream = "";
        /** Time for the client's first record and for the application to accept the connection. */
        private Duration connectTimeout = Duration.ofSeconds(10);

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getUpstream() { return upstream; }
        public void setUpstream(String upstream) { this.upstream = upstream; }
        public Duration getConnectTimeout() { return connectTimeout; }
        public void setConnectTimeout(Duration connectTimeout) { this.connectTimeout = connectTimeout; }
    }

    public static class Lockout {
        /** Records that fail to authenticate (wrong token / tampering) per client address before 429. 0 disables. */
        private int maxFailures = 10;
        /** Window in which failures are counted, and how long the lock lasts. */
        private Duration duration = Duration.ofMinutes(15);

        public int getMaxFailures() { return maxFailures; }
        public void setMaxFailures(int maxFailures) { this.maxFailures = maxFailures; }
        public Duration getDuration() { return duration; }
        public void setDuration(Duration duration) { this.duration = duration; }
    }

    public static class Cors {
        /** Origins allowed to call the tunnel endpoints from a browser ("*" for any). Empty = same-origin only. */
        private List<String> allowedOrigins = new ArrayList<>();
        /** Send Access-Control-Allow-Credentials: true (cookies). Not combinable with "*". */
        private boolean allowCredentials = false;

        public List<String> getAllowedOrigins() { return allowedOrigins; }
        public void setAllowedOrigins(List<String> allowedOrigins) { this.allowedOrigins = allowedOrigins; }
        public boolean isAllowCredentials() { return allowCredentials; }
        public void setAllowCredentials(boolean allowCredentials) { this.allowCredentials = allowCredentials; }
    }

    public static class Servlet {
        /**
         * Servlet filter only. false (default): continue the filter chain with the restored request, which
         * suits applications served by one servlet mapped to "/" (Spring MVC). true: forward the restored
         * request through a RequestDispatcher so the container maps it to the right servlet again.
         */
        private boolean forward = false;

        public boolean isForward() { return forward; }
        public void setForward(boolean forward) { this.forward = forward; }
    }

    public static class Redis {
        /** Prefix of every Redis key Veilgate writes. */
        private String keyPrefix = "veilgate:";

        public String getKeyPrefix() { return keyPrefix; }
        public void setKeyPrefix(String keyPrefix) { this.keyPrefix = keyPrefix; }
    }

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public String getToken() { return token; }
    public void setToken(String token) { this.token = token; }
    public String getBasePath() { return basePath; }
    public void setBasePath(String basePath) { this.basePath = basePath; }
    public String getOpenPath() { return openPath; }
    public void setOpenPath(String openPath) { this.openPath = openPath; }
    public String getCallPath() { return callPath; }
    public void setCallPath(String callPath) { this.callPath = callPath; }
    public String getSessionHeader() { return sessionHeader; }
    public void setSessionHeader(String sessionHeader) { this.sessionHeader = sessionHeader == null ? "" : sessionHeader.trim(); }
    public boolean isErrorCodes() { return errorCodes; }
    public void setErrorCodes(boolean errorCodes) { this.errorCodes = errorCodes; }
    public boolean isInheritHeaders() { return inheritHeaders; }
    public void setInheritHeaders(boolean inheritHeaders) { this.inheritHeaders = inheritHeaders; }
    public java.util.List<String> getCompress() { return compress; }
    public void setCompress(java.util.List<String> compress) { this.compress = compress; }
    public int getMinLevel() { return minLevel; }
    public void setMinLevel(int minLevel) { this.minLevel = minLevel; }
    public Store getSessionStore() { return sessionStore; }
    public void setSessionStore(Store sessionStore) { this.sessionStore = sessionStore; }
    public Duration getSessionTtl() { return sessionTtl; }
    public void setSessionTtl(Duration sessionTtl) { this.sessionTtl = sessionTtl; }
    public Duration getPendingTtl() { return pendingTtl; }
    public void setPendingTtl(Duration pendingTtl) { this.pendingTtl = pendingTtl; }
    public int getSeenMax() { return seenMax; }
    public void setSeenMax(int seenMax) { this.seenMax = seenMax; }
    public int getMaxBodySize() { return maxBodySize; }
    public void setMaxBodySize(int maxBodySize) { this.maxBodySize = maxBodySize; }
    public List<String> getProtectedPaths() { return protectedPaths; }
    public void setProtectedPaths(List<String> protectedPaths) { this.protectedPaths = protectedPaths; }
    public List<String> getPreviousTokens() { return previousTokens; }
    public void setPreviousTokens(List<String> previousTokens) { this.previousTokens = previousTokens; }
    public int getPad() { return pad; }
    public void setPad(int pad) { this.pad = pad; }
    public List<String> getOuterHeaders() { return outerHeaders; }
    public void setOuterHeaders(List<String> outerHeaders) { this.outerHeaders = outerHeaders; }
    public Duration getMaxLifetime() { return maxLifetime; }
    public void setMaxLifetime(Duration maxLifetime) { this.maxLifetime = maxLifetime; }
    public int getMaxPending() { return maxPending; }
    public void setMaxPending(int maxPending) { this.maxPending = maxPending; }
    public String getWsPath() { return wsPath; }
    public void setWsPath(String wsPath) { this.wsPath = wsPath; }
    public HandshakeLimit getHandshakeLimit() { return handshakeLimit; }
    public Ws getWs() { return ws; }
    public Lockout getLockout() { return lockout; }
    public Cors getCors() { return cors; }
    public Redis getRedis() { return redis; }
    public Servlet getServlet() { return servlet; }
    public Fields getFields() { return fields; }
}
