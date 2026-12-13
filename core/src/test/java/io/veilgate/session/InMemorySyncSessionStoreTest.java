package io.veilgate.session;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

class InMemorySyncSessionStoreTest {
    private static final Duration PENDING = Duration.ofSeconds(60), IDLE = Duration.ofHours(1);
    private final AtomicLong now = new AtomicLong(1_000);
    private final SessionData data = new SessionData("hybrid-768", new byte[32], new byte[32], new byte[32], false);

    private InMemorySyncSessionStore store(Duration maxLifetime, int maxPending) {
        return new InMemorySyncSessionStore(now::get, maxLifetime, maxPending);
    }

    @Test
    void sessionEndsAtItsMaximumLifetimeHoweverBusyItIs() {
        InMemorySyncSessionStore store = store(Duration.ofHours(3), 0);
        store.create("a", data, PENDING);
        for (int i = 1; i <= 5; i++) {                       // one record every 30 minutes keeps it from going idle
            assertThat(store.acceptCounter("a", i, 1024, IDLE)).isTrue();
            now.addAndGet(Duration.ofMinutes(30).toMillis());
        }
        assertThat(store.find("a")).isNotNull();             // 2.5 h old
        assertThat(store.acceptCounter("a", 6, 1024, IDLE)).isTrue();
        now.addAndGet(Duration.ofMinutes(30).toMillis());    // 3 h old: gone although a record arrived 30 minutes ago
        assertThat(store.find("a")).isNull();
        assertThat(store.acceptCounter("a", 7, 1024, IDLE)).isFalse();
        assertThat(store.nextOutCounter("a")).isNull();
    }

    @Test
    void zeroLifetimeMeansNoLimit() {
        InMemorySyncSessionStore store = store(Duration.ZERO, 0);
        store.create("a", data, PENDING);
        for (int i = 1; i <= 60; i++) {
            assertThat(store.acceptCounter("a", i, 1024, IDLE)).isTrue();
            now.addAndGet(Duration.ofMinutes(30).toMillis());
        }
        assertThat(store.find("a")).isNotNull();
    }

    @Test
    void handshakeFloodEvictsTheOldestWaitingSessionsNeverAnAuthenticatedOne() {
        InMemorySyncSessionStore store = store(Duration.ofHours(24), 3);
        store.create("live", data, PENDING);
        assertThat(store.acceptCounter("live", 1, 1024, IDLE)).isTrue();
        for (String sid : new String[] {"p1", "p2", "p3", "p4", "p5"}) store.create(sid, data, PENDING);
        assertThat(store.size()).isEqualTo(4);               // "live" and the three newest pending
        assertThat(store.find("p1")).isNull();
        assertThat(store.find("p2")).isNull();
        for (String sid : new String[] {"live", "p3", "p4", "p5"}) assertThat(store.find(sid)).as(sid).isNotNull();
        // A session that authenticates leaves the waiting list and is no longer a candidate.
        assertThat(store.acceptCounter("p3", 1, 1024, IDLE)).isTrue();
        for (String sid : new String[] {"p6", "p7", "p8"}) store.create(sid, data, PENDING);
        assertThat(store.find("p3")).isNotNull();
        assertThat(store.find("p4")).isNull();
        assertThat(store.find("p5")).isNull();
    }

    @Test
    void expiredSessionsAreNeverServedAndAreCollectedLater() {
        InMemorySyncSessionStore store = store(Duration.ofHours(24), 0);
        for (int i = 0; i < 100; i++) store.create("s" + i, data, Duration.ofSeconds(1));
        now.addAndGet(2_000);                                // all expired, last sweep 2 s ago
        store.create("x", data, Duration.ofSeconds(1));
        assertThat(store.find("s0")).isNull();
        now.addAndGet(5_000);
        store.create("y", data, Duration.ofSeconds(1));
        assertThat(store.size()).isEqualTo(1);
    }
}
