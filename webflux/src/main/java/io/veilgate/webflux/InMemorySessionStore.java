package io.veilgate.webflux;

import java.time.Duration;
import java.util.function.LongSupplier;

import io.veilgate.session.InMemorySyncSessionStore;
import io.veilgate.session.SessionData;
import reactor.core.publisher.Mono;

/** Sessions in this JVM's memory. Right for a single gateway instance; sessions die with the process. */
public class InMemorySessionStore implements SessionStore {

    private final InMemorySyncSessionStore store;

    public InMemorySessionStore() { this.store = new InMemorySyncSessionStore(); }

    /** @param clock millisecond clock, injectable for tests */
    public InMemorySessionStore(LongSupplier clock) { this.store = new InMemorySyncSessionStore(clock); }

    @Override
    public Mono<Void> create(String sid, SessionData data, Duration pendingTtl) {
        return Mono.fromRunnable(() -> store.create(sid, data, pendingTtl));
    }

    @Override
    public Mono<SessionData> find(String sid) { return Mono.fromSupplier(() -> store.find(sid)); }

    @Override
    public Mono<Boolean> acceptCounter(String sid, long counter, int seenMax, Duration idleTtl) {
        return Mono.fromSupplier(() -> store.acceptCounter(sid, counter, seenMax, idleTtl));
    }

    @Override
    public Mono<Long> nextOutCounter(String sid) { return Mono.fromSupplier(() -> store.nextOutCounter(sid)); }

    @Override
    public Mono<Void> delete(String sid) { return Mono.fromRunnable(() -> store.delete(sid)); }

    @Override
    public Mono<Long> recordFailure(String key, Duration window) {
        return Mono.fromSupplier(() -> store.recordFailure(key, window));
    }

    @Override
    public Mono<Long> failures(String key) { return Mono.fromSupplier(() -> store.failures(key)); }

    /** Number of live sessions (for metrics/tests). */
    public int size() { return store.size(); }
}
