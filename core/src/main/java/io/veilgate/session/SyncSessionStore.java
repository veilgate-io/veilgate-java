package io.veilgate.session;

import java.time.Duration;

/**
 * Where tunnel sessions live, for blocking servers (the servlet filter). {@link InMemorySyncSessionStore}
 * serves a single instance; a Redis-backed store lets any instance open any session's records.
 * Implement this interface to plug in another backend.
 */
public interface SyncSessionStore {

    /** Store a fresh, not-yet-authenticated session that expires after {@code pendingTtl}. */
    void create(String sid, SessionData data, Duration pendingTtl);

    /** The session, or {@code null} when unknown or expired. */
    SessionData find(String sid);

    /**
     * Atomically record a request counter that has just authenticated and mark the session
     * authenticated with its idle TTL renewed.
     *
     * @return {@code false} when the counter was already seen or is at/below the floor (a replay)
     */
    boolean acceptCounter(String sid, long counter, int seenMax, Duration idleTtl);

    /** Next server→client record counter (1, 2, 3 …; never reused), or {@code null} when the session is gone. */
    Long nextOutCounter(String sid);

    void delete(String sid);

    /** Count one failed attempt for {@code key} (e.g. a client address); returns the count inside the window. */
    long recordFailure(String key, Duration window);

    /** Failed attempts currently counted for {@code key}. */
    long failures(String key);
}
