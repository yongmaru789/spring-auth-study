package com.springauthstudy.auth;

import java.time.Duration;
import java.util.List;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

@Component
public class RedisLoginAttemptStore implements LoginAttemptStore {

    private static final String KEY_PREFIX = "login-attempt:";

    // INCR 과 PEXPIRE 를 따로 보내면 그 사이에 앱이 죽었을 때 만료 없는 카운터가 남아 영영 잠긴다.
    // Lua 스크립트는 Redis 안에서 중간에 끼어듦 없이 한 번에 실행된다.
    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> INCREMENT = new DefaultRedisScript<>("""
            local count = redis.call('INCR', KEYS[1])
            if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
            return {count, redis.call('PTTL', KEYS[1])}
            """, List.class);

    // 없는 키에 DECR 하면 만료 없는 -1 이 생기므로 있을 때만 뺀다.
    private static final DefaultRedisScript<Long> DECREMENT = new DefaultRedisScript<>("""
            if redis.call('EXISTS', KEYS[1]) == 1 then return redis.call('DECR', KEYS[1]) end
            return 0
            """, Long.class);

    private final StringRedisTemplate redis;

    public RedisLoginAttemptStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public Attempt increment(String key, Duration window) {
        List<?> result = redis.execute(INCREMENT, List.of(KEY_PREFIX + key), String.valueOf(window.toMillis()));
        return new Attempt((Long) result.get(0), Duration.ofMillis((Long) result.get(1)));
    }

    @Override
    public void decrement(String key) {
        redis.execute(DECREMENT, List.of(KEY_PREFIX + key));
    }

    @Override
    public void delete(String key) {
        redis.delete(KEY_PREFIX + key);
    }
}
