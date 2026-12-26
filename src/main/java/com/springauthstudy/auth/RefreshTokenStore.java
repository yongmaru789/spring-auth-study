package com.springauthstudy.auth;

import java.time.Duration;
import java.util.Optional;

/** Refresh Token 저장소. 키는 토큰 원문이 아니라 해시다. 운영은 Redis, 테스트는 메모리 구현을 쓴다. */
public interface RefreshTokenStore {

    void save(String tokenHash, Long memberId, Duration ttl);

    /** 꺼내면서 동시에 지운다. 같은 토큰을 동시에 두 번 써도 한 번만 성공해야 한다. */
    Optional<Long> consume(String tokenHash);
}
