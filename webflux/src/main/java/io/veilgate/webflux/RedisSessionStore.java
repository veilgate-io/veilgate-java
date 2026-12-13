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
 * {prefix}{sid}:s     hash  suite, c2s, s2c, chan, authed, out, floor
 * {prefix}{sid}:seen  zset  request counters already accepted
 * {prefix}fail:{key}  string failure counter with TTL
 * </pre>
 */
public class RedisSessionStore implements SessionStore {

    // KEYS[1] session hash, KEYS[2] seen zset. ARGV[1] counter, ARGV[2] seenMax, ARGV[3] idle TTL (ms).
    private static final RedisScript<Long> ACCEPT = RedisScript.of("""
            if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
            local floor = tonumber(redis.call('HGET', KEYS[1], 'floor') or '0')
            if tonumber(ARGV[1]) <= floor then return 0 end
            if redis.call('ZADD', KEYS[2], 'NX', ARGV[1], ARGV[1]) == 0 then return 0 end
            local max = tonumber(ARGV[2])
            if redis.call('ZCARD', KEYS[2]) > max then
              local popped = redis.call('ZPOPMIN', KEYS[2], math.floor(max / 2))
              redis.call('HSET', KEYS[1], 'floor', popped[#popped - 1])
            end
            redis.call('HSET', KEYS[1], 'authed', '1')
            redis.call('PEXPIRE', KEYS[1], ARGV[3])
            redis.call('PEXPIRE', KEYS[2], ARGV[3])
            return 1
            """, Long.class);

    private final ReactiveStringRedisTemplate redis;
    private final String prefix;

    public RedisSessionStore(ReactiveStringRedisTemplate redis, String keyPrefix) {
        this.redis = redis;
        this.prefix = keyPrefix;
    }

    private String sessionKey(String sid) { return prefix + "{" + sid + "}:s"; }
    private String seenKey(String sid) { return prefix + "{" + sid + "}:seen"; }
    private String failKey(String key) { return prefix + "fail:" + key; }
    private ReactiveHashOperations<String, String, String> hash() { return redis.opsForHash(); }

    @Override
    public Mono<Void> create(String sid, SessionData d, Duration pendingTtl) {
        Base64.Encoder b64 = Base64.getEncoder();
        Map<String, String> fields = Map.of(
                "suite", d.suiteId(),
                "c2s", b64.encodeToString(d.c2s()),
                "s2c", b64.encodeToString(d.s2c()),
                "chan", b64.encodeToString(d.chan()),
                "authed", d.authenticated() ? "1" : "0",
                "out", "0",
                "floor", "0");
        String key = sessionKey(sid);
        return hash().putAll(key, fields).then(redis.expire(key, pendingTtl)).then();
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
                        List.of(Long.toString(counter), Integer.toString(seenMax), Long.toString(idleTtl.toMillis())))
                .next()
                .map(r -> r == 1L)
                .defaultIfEmpty(false);
    }

    @Override
    public Mono<Long> nextOutCounter(String sid) {
        return hash().increment(sessionKey(sid), "out", 1L);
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
