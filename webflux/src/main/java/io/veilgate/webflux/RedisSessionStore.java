package io.veilgate.webflux;

import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.springframework.data.redis.core.ReactiveHashOperations;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

import io.veilgate.session.SessionData;
import reactor.core.publisher.Mono;

/**
 * Sessions in Redis, shared by every gateway instance. Session keys are stored in Redis as-is, so
 * treat that Redis as part of the trust boundary (private network, AUTH, TLS).
 *
 * <p>Layout (the {@code {sid}} hash tag keeps both keys in one cluster slot):
 * <pre>
 * {prefix}{sid}:s     hash  suite, c2s, s2c, chan, authed, out, floor, born
 * {prefix}{sid}:seen  zset  request counters already accepted
 * {prefix}fail:{key}  string failure counter with TTL
 * </pre>
 */
public class RedisSessionStore implements SessionStore {

    // KEYS[1] session hash, KEYS[2] seen zset. ARGV[1] counter, ARGV[2] seenMax, ARGV[3] idle TTL (ms),
    // ARGV[4] now (ms), ARGV[5] maximum session lifetime (ms, 0 = none).
    private static final RedisScript<Long> ACCEPT = RedisScript.of("""
            if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
            local ttl = tonumber(ARGV[3])
            local born = tonumber(redis.call('HGET', KEYS[1], 'born') or '0')
            local max = tonumber(ARGV[5])
            if max > 0 and born > 0 then
              local left = born + max - tonumber(ARGV[4])
              if left <= 0 then
                redis.call('DEL', KEYS[1], KEYS[2])
                return 0
              end
              if left < ttl then ttl = left end
            end
            local floor = tonumber(redis.call('HGET', KEYS[1], 'floor') or '0')
            if tonumber(ARGV[1]) <= floor then return 0 end
            if redis.call('ZADD', KEYS[2], 'NX', ARGV[1], ARGV[1]) == 0 then return 0 end
            local seenMax = tonumber(ARGV[2])
            if redis.call('ZCARD', KEYS[2]) > seenMax then
              local popped = redis.call('ZPOPMIN', KEYS[2], math.floor(seenMax / 2))
              redis.call('HSET', KEYS[1], 'floor', popped[#popped - 1])
            end
            redis.call('HSET', KEYS[1], 'authed', '1')
            redis.call('PEXPIRE', KEYS[1], ttl)
            redis.call('PEXPIRE', KEYS[2], ttl)
            return 1
            """, Long.class);

    // Fields and TTL in one step, so a session can never be left behind without an expiry.
    // KEYS[1] session hash. ARGV: suite, c2s, s2c, chan, authed, born (ms), pending TTL (ms).
    private static final RedisScript<Long> CREATE = RedisScript.of("""
            redis.call('HSET', KEYS[1], 'suite', ARGV[1], 'c2s', ARGV[2], 's2c', ARGV[3], 'chan', ARGV[4],
              'authed', ARGV[5], 'out', '0', 'floor', '0', 'born', ARGV[6])
            redis.call('PEXPIRE', KEYS[1], ARGV[7])
            return 1
            """, Long.class);

    // Same effect as HINCRBY out 1, but never resurrects a session that has expired or was deleted.
    private static final RedisScript<Long> NEXT_OUT = RedisScript.of("""
            if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
            return redis.call('HINCRBY', KEYS[1], 'out', 1)
            """, Long.class);

    /** A session is dropped this long after its handshake, however busy it is. */
    public static final Duration DEFAULT_MAX_LIFETIME = Duration.ofHours(24);

    private final ReactiveStringRedisTemplate redis;
    private final String prefix;
    private final long maxLifetimeMs;

    public RedisSessionStore(ReactiveStringRedisTemplate redis, String keyPrefix) {
        this(redis, keyPrefix, DEFAULT_MAX_LIFETIME);
    }

    /**
     * @param maxLifetime a session is dropped this long after its handshake, however busy it is; the
     *                    client then handshakes again. Zero or negative: no limit.
     */
    public RedisSessionStore(ReactiveStringRedisTemplate redis, String keyPrefix, Duration maxLifetime) {
        this.redis = redis;
        this.prefix = keyPrefix;
        this.maxLifetimeMs = maxLifetime == null ? 0 : Math.max(0, maxLifetime.toMillis());
    }

    private String sessionKey(String sid) { return prefix + "{" + sid + "}:s"; }
    private String seenKey(String sid) { return prefix + "{" + sid + "}:seen"; }
    private String failKey(String key) { return prefix + "fail:" + key; }
    private ReactiveHashOperations<String, String, String> hash() { return redis.opsForHash(); }

    @Override
    public Mono<Void> create(String sid, SessionData d, Duration pendingTtl) {
        Base64.Encoder b64 = Base64.getEncoder();
        return redis.execute(CREATE, List.of(sessionKey(sid)), List.of(
                        d.suiteId(), b64.encodeToString(d.c2s()), b64.encodeToString(d.s2c()), b64.encodeToString(d.chan()),
                        d.authenticated() ? "1" : "0", Long.toString(System.currentTimeMillis()),
                        Long.toString(pendingTtl.toMillis())))
                .then();
    }

    @Override
    public Mono<SessionData> find(String sid) {
        Base64.Decoder b64 = Base64.getDecoder();
        return hash().entries(sessionKey(sid))
                .collectMap(Map.Entry::getKey, Map.Entry::getValue)
                .filter(m -> m.containsKey("c2s") && m.containsKey("s2c") && m.containsKey("suite"))
                .map(m -> new SessionData(m.get("suite"), b64.decode(m.get("c2s")), b64.decode(m.get("s2c")),
                        b64.decode(m.getOrDefault("chan", "")), "1".equals(m.get("authed"))));
    }

    @Override
    public Mono<Boolean> acceptCounter(String sid, long counter, int seenMax, Duration idleTtl) {
        return redis.execute(ACCEPT, List.of(sessionKey(sid), seenKey(sid)),
                        List.of(Long.toString(counter), Integer.toString(seenMax), Long.toString(idleTtl.toMillis()),
                                Long.toString(System.currentTimeMillis()), Long.toString(maxLifetimeMs)))
                .next()
                .map(r -> r == 1L)
                .defaultIfEmpty(false);
    }

    @Override
    public Mono<Long> nextOutCounter(String sid) {
        return redis.execute(NEXT_OUT, List.of(sessionKey(sid))).next().filter(n -> n > 0L);
    }

    @Override
    public Mono<Void> delete(String sid) {
        return redis.delete(sessionKey(sid), seenKey(sid)).then();
    }

    @Override
    public Mono<Long> recordFailure(String key, Duration window) {
        String k = failKey(key);
        return redis.opsForValue().increment(k)
                .flatMap(n -> n == 1L ? redis.expire(k, window).thenReturn(n) : Mono.just(n));
    }

    @Override
    public Mono<Long> failures(String key) {
        return redis.opsForValue().get(failKey(key)).map(Long::parseLong).defaultIfEmpty(0L);
    }
}
