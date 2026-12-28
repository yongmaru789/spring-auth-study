package com.springauthstudy.auth;

import java.time.Duration;

/** 로그인 시도 횟수 저장소. 운영은 Redis, 테스트는 메모리 구현을 쓴다. */
public interface LoginAttemptStore {

    /**
     * 1 을 더하고 더한 뒤의 값을 돌려준다. 동시에 호출돼도 값이 겹치면 안 된다.
     * 유효 시간은 처음 만들 때만 건다. 이후 시도는 만료를 늦추지 않는다.
     */
    Attempt increment(String key, Duration window);

    /** 1 을 뺀다. 이미 만료돼 없으면 아무것도 하지 않는다. */
    void decrement(String key);

    void delete(String key);

    /**
     * @param count 이번 시도를 포함한 횟수
     * @param ttl   카운터가 사라질 때까지 남은 시간
     */
    record Attempt(long count, Duration ttl) {
    }
}
