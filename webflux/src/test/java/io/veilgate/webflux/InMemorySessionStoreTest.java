package io.veilgate.webflux;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

import io.veilgate.session.SessionData;

class InMemorySessionStoreTest {
    private final AtomicLong now = new AtomicLong(1_000);
    private final InMemorySessionStore store = new InMemorySessionStore(now::get);
    private final SessionData data = new SessionData("hybrid-768", new byte[32], new byte[32], new byte[32], false);
    private static final Duration PENDING = Duration.ofSeconds(60), IDLE = Duration.ofHours(24);

    @Test
    void replayedAndStaleCountersAreRefused() {
        store.create("s", data, PENDING).block();
        assertThat(store.acceptCounter("s", 1, 4, IDLE).block()).isTrue();
        assertThat(store.acceptCounter("s", 1, 4, IDLE).block()).isFalse();          // same counter again
        assertThat(store.acceptCounter("s", 3, 4, IDLE).block()).isTrue();           // out of order is fine
        assertThat(store.acceptCounter("s", 2, 4, IDLE).block()).isTrue();
        assertThat(store.acceptCounter("s", 4, 4, IDLE).block()).isTrue();
        assertThat(store.acceptCounter("s", 5, 4, IDLE).block()).isTrue();           // > seenMax: 1 and 2 dropped, floor = 2
        assertThat(store.acceptCounter("s", 2, 4, IDLE).block()).isFalse();          // at the floor
        assertThat(store.acceptCounter("s", 1, 4, IDLE).block()).isFalse();          // below the floor
        assertThat(store.acceptCounter("s", 6, 4, IDLE).block()).isTrue();
    }

    @Test
    void pendingSessionsExpireFastAuthenticatedOnesLive() {
        store.create("a", data, PENDING).block();
        store.create("b", data, PENDING).block();
        assertThat(store.acceptCounter("b", 1, 1024, IDLE).block()).isTrue();
        assertThat(store.find("b").block().authenticated()).isTrue();
        now.addAndGet(61_000);
        assertThat(store.find("a").block()).isNull();                                // never authenticated: gone after 60 s
        assertThat(store.find("b").block()).isNotNull();
        now.addAndGet(IDLE.toMillis());
        assertThat(store.find("b").block()).isNull();                                // idle for 24 h
        assertThat(store.acceptCounter("b", 2, 1024, IDLE).block()).isFalse();
    }

    @Test
    void outCountersNeverRepeatAndFailuresExpire() {
        store.create("s", data, PENDING).block();
        assertThat(store.nextOutCounter("s").block()).isEqualTo(1);
        assertThat(store.nextOutCounter("s").block()).isEqualTo(2);
        assertThat(store.recordFailure("1.2.3.4", Duration.ofMinutes(15)).block()).isEqualTo(1);
        assertThat(store.recordFailure("1.2.3.4", Duration.ofMinutes(15)).block()).isEqualTo(2);
        assertThat(store.failures("1.2.3.4").block()).isEqualTo(2);
        now.addAndGet(Duration.ofMinutes(16).toMillis());
        assertThat(store.failures("1.2.3.4").block()).isZero();
    }
}
