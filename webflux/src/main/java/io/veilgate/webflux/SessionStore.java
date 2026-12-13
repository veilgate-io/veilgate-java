package io.veilgate.webflux;

import java.time.Duration;

import io.veilgate.session.SessionData;
import reactor.core.publisher.Mono;

/**
 * Where tunnel sessions live. {@link InMemorySessionStore} serves a single gateway instance;
 * {@link RedisSessionStore} lets any instance behind a load balancer open any session's records.
 * Implement this interface (and expose it as a bean) to plug in another backend.
 */
public interface SessionStore {

    /** Store a fresh, not-yet-authenticated session that expires after {@code pendingTtl}. */
    Mono<Void> create(String sid, SessionData data, Duration pendingTtl);

    /** The session, or empty when unknown or expired. */
    Mono<SessionData> find(String sid);

    /**
     * Atomically record a request counter that has just authenticated (spec §6) and mark the session
     * authenticated with its idle TTL renewed.
     *
     * @return {@code false} when the counter was already seen or is at/below the floor (a replay)
     */
    Mono<Boolean> acceptCounter(String sid, long counter, int seenMax, Duration idleTtl);

    /** Next server→client record counter for the session (1, 2, 3 …; never reused). */
    Mono<Long> nextOutCounter(String sid);

    Mono<Void> delete(String sid);

    /** Count one failed attempt for {@code key} (e.g. a client address); returns the count inside the window. */
    Mono<Long> recordFailure(String key, Duration window);

    /** Failed attempts currently counted for {@code key}. */
    Mono<Long> failures(String key);
}
