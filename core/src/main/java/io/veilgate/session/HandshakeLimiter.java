package io.veilgate.session;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Bounds the handshakes answered per client. A handshake costs a KEM operation and a stored session
 * and needs no token, so without a bound anyone can make the server do that work. Counted per
 * instance, in memory, in a fixed window that starts with the client's first handshake.
 */
public final class HandshakeLimiter {

    private static final int SWEEP_AT = 10_000, CLEAR_AT = 100_000;

    private record Window(long count, long resetAt) {}

    private final ConcurrentHashMap<String, Window> windows = new ConcurrentHashMap<>();
    private final int max;
    private final long windowMs;
    private final LongSupplier clock;

    /** @param max handshakes per window; zero or negative: no limit */
    public HandshakeLimiter(int max, Duration window) { this(max, window, System::currentTimeMillis); }

    public HandshakeLimiter(int max, Duration window, LongSupplier clock) {
        this.max = max;
        this.windowMs = window == null ? 60_000 : Math.max(1, window.toMillis());
        this.clock = clock;
    }

    /** Count one handshake for the client. @return false when it is over the limit */
    public boolean allow(String client) {
        if (max <= 0) return true;
        long now = clock.getAsLong();
        if (windows.size() >= SWEEP_AT) {
            windows.values().removeIf(w -> w.resetAt() <= now);
            if (windows.size() >= CLEAR_AT) windows.clear();
        }
        return windows.compute(client, (k, w) -> w == null || w.resetAt() <= now
                ? new Window(1, now + windowMs)
                : new Window(w.count() + 1, w.resetAt())).count() <= max;
    }
}
