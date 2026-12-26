package com.springauthstudy.auth;

import java.time.Duration;
import java.util.Optional;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

@Component
public class RedisRefreshTokenStore implements RefreshTokenStore {

    private static final String KEY_PREFIX = "refresh:";

    private final StringRedisTemplate redis;

    public RedisRefreshTokenStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public void save(String tokenHash, Long memberId, Duration ttl) {
        // TTL 을 함께 걸어 두면 만료된 토큰은 Redis 가 알아서 지운다.
        redis.opsForValue().set(KEY_PREFIX + tokenHash, String.valueOf(memberId), ttl);
    }

    @Override
    public Optional<Long> consume(String tokenHash) {
        // GETDEL: 읽기와 삭제가 한 명령이라 동시에 두 요청이 와도 하나만 값을 받는다.
        String value = redis.opsForValue().getAndDelete(KEY_PREFIX + tokenHash);
        return Optional.ofNullable(value).map(Long::valueOf);
    }
}
