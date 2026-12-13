package io.veilgate.session;

import java.time.Duration;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/** Sessions in this JVM's memory. Right for a single instance; sessions die with the process. */
public class InMemorySyncSessionStore implements SyncSessionStore {

    /** A session is dropped this long after its handshake, however busy it is. */
    public static final Duration DEFAULT_MAX_LIFETIME = Duration.ofHours(24);
    /** Sessions that may wait for their first record at once. */
    public static final int DEFAULT_MAX_PENDING = 10_000;

    private static final long SWEEP_INTERVAL_MS = 5_000;

    private static final class Entry {
        SessionData data;
        long expiresAt;
        long deadline;
        long floor;
        long out;
        final TreeSet<Long> seen = new TreeSet<>();
    }

    private record Failures(long count, long expiresAt) {}

    private final ConcurrentHashMap<String, Entry> sessions = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Failures> failures = new ConcurrentHashMap<>();
    /** Sids that have not authenticated yet, oldest first. Guarded by itself. */
    private final LinkedHashSet<String> pending = new LinkedHashSet<>();
    private final LongSupplier clock;
    private final long maxLifetimeMs;
    private final int maxPending;
    private volatile long sweptAt = Long.MIN_VALUE;

    public InMemorySyncSessionStore() { this(System::currentTimeMillis); }

    /** @param clock millisecond clock, injectable for tests */
    public InMemorySyncSessionStore(LongSupplier clock) { this(clock, DEFAULT_MAX_LIFETIME, DEFAULT_MAX_PENDING); }

    /**
     * @param clock       millisecond clock, injectable for tests
     * @param maxLifetime a session is dropped this long after its handshake, however busy it is; the
     *                    client then handshakes again. Zero or negative: no limit.
     * @param maxPending  sessions that may wait for their first record at once. A handshake beyond that
     *                    evicts the oldest waiting one, so a flood of handshakes cannot grow the store.
     *                    Zero or negative: no limit.
     */
    public InMemorySyncSessionStore(LongSupplier clock, Duration maxLifetime, int maxPending) {
        this.clock = clock;
        this.maxLifetimeMs = maxLifetime == null ? 0 : maxLifetime.toMillis();
        this.maxPending = maxPending;
    }

    @Override
    public void create(String sid, SessionData data, Duration pendingTtl) {
        long now = clock.getAsLong();
        if (sweptAt == Long.MIN_VALUE || now - sweptAt >= SWEEP_INTERVAL_MS) sweep();
        Entry e = new Entry();
        e.data = data;
        e.expiresAt = now + pendingTtl.toMillis();
        e.deadline = maxLifetimeMs > 0 ? now + maxLifetimeMs : Long.MAX_VALUE;
        sessions.put(sid, e);
        if (data.authenticated()) return;
        String evicted = null;
        synchronized (pending) {
            pending.remove(sid);
            pending.add(sid);
            if (maxPending > 0 && pending.size() > maxPending) {
                Iterator<String> oldest = pending.iterator();
                evicted = oldest.next();
                oldest.remove();
            }
        }
        if (evicted != null) sessions.remove(evicted);
    }

    @Override
    public SessionData find(String sid) {
        Entry e = live(sid);
        if (e == null) return null;
        synchronized (e) { return e.data; }
    }

    @Override
    public boolean acceptCounter(String sid, long counter, int seenMax, Duration idleTtl) {
        Entry e = live(sid);
        if (e == null) return false;
        boolean authenticatedNow = false;
        synchronized (e) {
            if (counter <= e.floor || !e.seen.add(counter)) return false;
            if (e.seen.size() > seenMax) {
                for (int i = 0, drop = seenMax / 2; i < drop; i++) e.floor = e.seen.pollFirst();
            }
            if (!e.data.authenticated()) {
                e.data = new SessionData(e.data.suiteId(), e.data.c2s(), e.data.s2c(), e.data.chan(), true);
                authenticatedNow = true;
            }
            e.expiresAt = Math.min(clock.getAsLong() + idleTtl.toMillis(), e.deadline);
        }
        if (authenticatedNow) {
            synchronized (pending) { pending.remove(sid); }
            // The session may have been evicted as the oldest waiting one in the meantime; it is live again.
            sessions.putIfAbsent(sid, e);
        }
        return true;
    }

    @Override
    public Long nextOutCounter(String sid) {
        Entry e = live(sid);
        if (e == null) return null;
        synchronized (e) { return ++e.out; }
    }

    @Override
    public void delete(String sid) {
        sessions.remove(sid);
        synchronized (pending) { pending.remove(sid); }
    }

    @Override
    public long recordFailure(String key, Duration window) {
        long now = clock.getAsLong();
        return failures.compute(key, (k, f) -> f == null || f.expiresAt() <= now
                ? new Failures(1, now + window.toMillis())
                : new Failures(f.count() + 1, f.expiresAt())).count();
    }

    @Override
    public long failures(String key) {
        Failures f = failures.get(key);
        return f == null || f.expiresAt() <= clock.getAsLong() ? 0L : f.count();
    }

    /** Number of live sessions (for metrics/tests). */
    public int size() { sweep(); return sessions.size(); }

    private Entry live(String sid) {
        Entry e = sessions.get(sid);
        if (e == null) return null;
        if (e.expiresAt <= clock.getAsLong()) {
            sessions.remove(sid, e);
            synchronized (pending) { pending.remove(sid); }
            return null;
        }
        return e;
    }

    private void sweep() {
        long now = clock.getAsLong();
        sweptAt = now;
        sessions.values().removeIf(e -> e.expiresAt <= now);
        failures.values().removeIf(f -> f.expiresAt() <= now);
        synchronized (pending) { pending.removeIf(sid -> !sessions.containsKey(sid)); }
    }
}
