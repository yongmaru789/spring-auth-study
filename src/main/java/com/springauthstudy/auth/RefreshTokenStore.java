package com.springauthstudy.auth;

import java.time.Duration;

/**
 * Refresh Token 저장소. 키는 토큰 원문이 아니라 해시다. 운영은 Redis, 테스트는 메모리 구현을 쓴다.
 *
 * 로그인 한 번에서 교체를 거듭하며 이어지는 토큰들을 한 묶음(family)으로 관리한다.
 * 묶음에서 쓸 수 있는 토큰은 가장 최근 것 하나뿐이다.
 */
public interface RefreshTokenStore {

    /** 로그인. 새 묶음을 만들고 첫 토큰을 저장한다. */
    void create(String tokenHash, Long memberId, Duration ttl);

    /**
     * 옛 토큰을 새 토큰으로 교체한다. 확인과 교체는 중간에 끼어듦 없이 한 번에 일어나야 한다.
     * 이미 교체된 토큰이 다시 오면 묶음 전체를 폐기하고 REUSED 를 돌려준다.
     */
    Rotation rotate(String oldHash, String newHash, Duration ttl);

    /** 이 토큰이 속한 묶음 전체를 폐기한다. 모르는 토큰이면 아무것도 하지 않는다. */
    void revoke(String tokenHash);

    /** @param memberId UNKNOWN 이면 null */
    record Rotation(Status status, Long memberId) {
    }

    enum Status {
        ROTATED, REUSED, UNKNOWN
    }
}
