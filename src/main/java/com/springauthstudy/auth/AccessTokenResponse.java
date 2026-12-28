package com.springauthstudy.auth;

/**
 * 갱신 결과. Refresh Token 은 쿠키로 나간다.
 *
 * @param expiresIn accessToken 의 유효 시간(초)
 */
public record AccessTokenResponse(String accessToken, long expiresIn) {

    @Override
    public String toString() {
        return "AccessTokenResponse[accessToken=****, expiresIn=" + expiresIn + "]";
    }
}
