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
    /** Where the tunnel endpoints live: {base-path}/hello and {base-path}/call. */
    private String basePath = "/pq";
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
    private final Lockout lockout = new Lockout();
    private final Cors cors = new Cors();
    private final Redis redis = new Redis();
    private final Servlet servlet = new Servlet();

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
    public Lockout getLockout() { return lockout; }
    public Cors getCors() { return cors; }
    public Redis getRedis() { return redis; }
    public Servlet getServlet() { return servlet; }
}
