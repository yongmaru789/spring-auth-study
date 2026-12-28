package com.springauthstudy.auth;

/**
 * @param expiresIn accessToken 의 유효 시간(초)
 */
public record TokenPair(String accessToken, String refreshToken, long expiresIn) {

    @Override
    public String toString() {
        return "TokenPair[accessToken=****, refreshToken=****, expiresIn=" + expiresIn + "]";
    }
}
