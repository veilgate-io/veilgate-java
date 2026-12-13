package io.veilgate.servlet;

import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.springframework.data.redis.core.HashOperations;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

import io.veilgate.session.SessionData;
import io.veilgate.session.SyncSessionStore;

/**
 * Sessions in Redis, shared by every instance. Session keys are stored in Redis as-is, so treat that
 * Redis as part of the trust boundary (private network, AUTH, TLS).
 *
 * <p>Same layout and counter script as the reactive store of {@code veilgate-webflux}, so servlet and
 * WebFlux instances can share sessions (the {@code {sid}} hash tag keeps both keys in one cluster slot):
 * <pre>
 * {prefix}{sid}:s     hash  suite, c2s, s2c, chan, authed, out, floor
 * {prefix}{sid}:seen  zset  request counters already accepted
 * {prefix}fail:{key}  string failure counter with TTL
 * </pre>
 */
public class RedisSyncSessionStore implements SyncSessionStore {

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

    // Same effect as HINCRBY out 1, but never resurrects a session that has expired or was deleted.
    private static final RedisScript<Long> NEXT_OUT = RedisScript.of("""
            if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
            return redis.call('HINCRBY', KEYS[1], 'out', 1)
            """, Long.class);

    private final StringRedisTemplate redis;
    private final String prefix;

    public RedisSyncSessionStore(StringRedisTemplate redis, String keyPrefix) {
        this.redis = redis;
        this.prefix = keyPrefix;
    }

    private String sessionKey(String sid) { return prefix + "{" + sid + "}:s"; }
    private String seenKey(String sid) { return prefix + "{" + sid + "}:seen"; }
    private String failKey(String key) { return prefix + "fail:" + key; }
    private HashOperations<String, String, String> hash() { return redis.opsForHash(); }

    @Override
    public void create(String sid, SessionData d, Duration pendingTtl) {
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
        hash().putAll(key, fields);
        redis.expire(key, pendingTtl);
    }

    @Override
    public SessionData find(String sid) {
        Map<String, String> m = hash().entries(sessionKey(sid));
        if (m == null || !m.containsKey("c2s") || !m.containsKey("s2c") || !m.containsKey("suite")) return null;
        Base64.Decoder b64 = Base64.getDecoder();
        return new SessionData(m.get("suite"), b64.decode(m.get("c2s")), b64.decode(m.get("s2c")),
                b64.decode(m.getOrDefault("chan", "")), "1".equals(m.get("authed")));
    }

    @Override
    public boolean acceptCounter(String sid, long counter, int seenMax, Duration idleTtl) {
        Long r = redis.execute(ACCEPT, List.of(sessionKey(sid), seenKey(sid)),
                Long.toString(counter), Integer.toString(seenMax), Long.toString(idleTtl.toMillis()));
        return r != null && r == 1L;
    }

    @Override
    public Long nextOutCounter(String sid) {
        Long n = redis.execute(NEXT_OUT, List.of(sessionKey(sid)));
        return n == null || n == 0L ? null : n;
    }

    @Override
    public void delete(String sid) {
        redis.delete(List.of(sessionKey(sid), seenKey(sid)));
    }

    @Override
    public long recordFailure(String key, Duration window) {
        String k = failKey(key);
        Long n = redis.opsForValue().increment(k);
        if (n != null && n == 1L) redis.expire(k, window);
        return n == null ? 0L : n;
    }

    @Override
    public long failures(String key) {
        String v = redis.opsForValue().get(failKey(key));
        if (v == null) return 0L;
        try {
            return Long.parseLong(v);
        } catch (NumberFormatException e) {
            return 0L;
        }
    }
}
