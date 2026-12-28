package com.springauthstudy.global.exception;

import java.time.Duration;

/** 로그인 시도 횟수 초과. 언제 다시 시도할 수 있는지를 함께 전달한다. */
public class TooManyLoginAttemptsException extends BusinessException {

    private final Duration retryAfter;

    public TooManyLoginAttemptsException(Duration retryAfter) {
        super(ErrorCode.TOO_MANY_LOGIN_ATTEMPTS);
        this.retryAfter = retryAfter;
    }

    public Duration getRetryAfter() {
        return retryAfter;
    }
}
