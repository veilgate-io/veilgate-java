package io.veilgate.session;

import java.time.Duration;
import java.util.Iterator;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/** Sessions in this JVM's memory. Right for a single instance; sessions die with the process. */
public class InMemorySyncSessionStore implements SyncSessionStore {

    private static final class Entry {
        SessionData data;
        long expiresAt;
        long floor;
        long out;
        final TreeSet<Long> seen = new TreeSet<>();
    }

    private record Failures(long count, long expiresAt) {}

    private final ConcurrentHashMap<String, Entry> sessions = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Failures> failures = new ConcurrentHashMap<>();
    private final LongSupplier clock;

    public InMemorySyncSessionStore() { this(System::currentTimeMillis); }

    /** @param clock millisecond clock, injectable for tests */
    public InMemorySyncSessionStore(LongSupplier clock) { this.clock = clock; }

    @Override
    public void create(String sid, SessionData data, Duration pendingTtl) {
        sweep();
        Entry e = new Entry();
        e.data = data;
        e.expiresAt = clock.getAsLong() + pendingTtl.toMillis();
        sessions.put(sid, e);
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
        synchronized (e) {
            if (counter <= e.floor || !e.seen.add(counter)) return false;
            if (e.seen.size() > seenMax) {
                for (int i = 0, drop = seenMax / 2; i < drop; i++) e.floor = e.seen.pollFirst();
            }
            if (!e.data.authenticated()) {
                e.data = new SessionData(e.data.suiteId(), e.data.c2s(), e.data.s2c(), e.data.chan(), true);
            }
            e.expiresAt = clock.getAsLong() + idleTtl.toMillis();
            return true;
        }
    }

    @Override
    public Long nextOutCounter(String sid) {
        Entry e = live(sid);
        if (e == null) return null;
        synchronized (e) { return ++e.out; }
    }

    @Override
    public void delete(String sid) { sessions.remove(sid); }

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
        if (e.expiresAt <= clock.getAsLong()) { sessions.remove(sid, e); return null; }
        return e;
    }

    private void sweep() {
        long now = clock.getAsLong();
        for (Iterator<Entry> it = sessions.values().iterator(); it.hasNext();) if (it.next().expiresAt <= now) it.remove();
        failures.values().removeIf(f -> f.expiresAt() <= now);
    }
}
