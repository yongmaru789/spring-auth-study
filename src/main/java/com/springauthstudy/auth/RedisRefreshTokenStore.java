package com.springauthstudy.auth;

import java.time.Duration;
import java.util.List;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

/**
 * refresh:{토큰 해시}        = "회원ID:묶음ID"      교체된 뒤에도 만료까지 남긴다. 재사용을 알아보는 근거다.
 * refresh-family:{묶음ID}    = 지금 유효한 토큰 해시  지우면 묶음 전체가 무효가 된다.
 *
 * 묶음ID 는 첫 토큰의 해시다. 스크립트 안에서 키 이름을 조립하므로 Redis Cluster 에서는 쓸 수 없다.
 */
@Component
public class RedisRefreshTokenStore implements RefreshTokenStore {

    private static final String TOKEN_PREFIX = "refresh:";
    private static final String FAMILY_PREFIX = "refresh-family:";

    // KEYS: 토큰, 묶음 / ARGV: 값, 토큰 해시, TTL(ms)
    private static final DefaultRedisScript<Long> CREATE = new DefaultRedisScript<>("""
            redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[3])
            redis.call('SET', KEYS[2], ARGV[2], 'PX', ARGV[3])
            return 1
            """, Long.class);

    // KEYS: 옛 토큰, 새 토큰 / ARGV: 옛 해시, 새 해시, TTL(ms), 묶음 키 접두사
    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> ROTATE = new DefaultRedisScript<>("""
            local value = redis.call('GET', KEYS[1])
            if not value then return {'UNKNOWN'} end
            local member, family = string.match(value, '^(%d+):(%x+)$')
            if not member then return {'UNKNOWN'} end
            local familyKey = ARGV[4] .. family
            local current = redis.call('GET', familyKey)
            if not current then return {'UNKNOWN'} end
            if current ~= ARGV[1] then
                redis.call('DEL', familyKey)
                return {'REUSED', member}
            end
            redis.call('SET', KEYS[2], value, 'PX', ARGV[3])
            redis.call('SET', familyKey, ARGV[2], 'PX', ARGV[3])
            return {'ROTATED', member}
            """, List.class);

    // KEYS: 토큰 / ARGV: 묶음 키 접두사
    private static final DefaultRedisScript<Long> REVOKE = new DefaultRedisScript<>("""
            local value = redis.call('GET', KEYS[1])
            if not value then return 0 end
            local family = string.match(value, ':(%x+)$')
            if family then redis.call('DEL', ARGV[1] .. family) end
            return redis.call('DEL', KEYS[1])
            """, Long.class);

    private final StringRedisTemplate redis;

    public RedisRefreshTokenStore(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public void create(String tokenHash, Long memberId, Duration ttl) {
        redis.execute(CREATE, List.of(TOKEN_PREFIX + tokenHash, FAMILY_PREFIX + tokenHash),
                memberId + ":" + tokenHash, tokenHash, String.valueOf(ttl.toMillis()));
    }

    @Override
    public Rotation rotate(String oldHash, String newHash, Duration ttl) {
        List<?> result = redis.execute(ROTATE, List.of(TOKEN_PREFIX + oldHash, TOKEN_PREFIX + newHash),
                oldHash, newHash, String.valueOf(ttl.toMillis()), FAMILY_PREFIX);
        Long memberId = result.size() > 1 ? Long.valueOf((String) result.get(1)) : null;
        return new Rotation(Status.valueOf((String) result.get(0)), memberId);
    }

    @Override
    public void revoke(String tokenHash) {
        redis.execute(REVOKE, List.of(TOKEN_PREFIX + tokenHash), FAMILY_PREFIX);
    }
}
