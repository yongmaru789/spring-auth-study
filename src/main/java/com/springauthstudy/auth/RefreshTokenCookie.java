package com.springauthstudy.auth;

import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

/**
 * Refresh Token 을 담는 쿠키. 값은 Set-Cookie 헤더로만 나가고 응답 본문에는 싣지 않는다.
 */
@Component
public class RefreshTokenCookie {

    public static final String NAME = "refresh_token";

    private final RefreshTokenProperties properties;

    public RefreshTokenCookie(RefreshTokenProperties properties) {
        this.properties = properties;
    }

    public String issue(String refreshToken, HttpServletRequest request) {
        return build(refreshToken, properties.expiration(), request);
    }

    /** 브라우저에서 쿠키를 지운다. 이름과 path 가 발급할 때와 같아야 지워진다. */
    public String expire(HttpServletRequest request) {
        return build("", Duration.ZERO, request);
    }

    private String build(String value, Duration maxAge, HttpServletRequest request) {
        return ResponseCookie.from(NAME, value)
                // JavaScript 가 읽지 못한다. XSS 가 있어도 토큰 값을 빼돌릴 수 없다.
                .httpOnly(true)
                // 로컬은 http 라 요청에 맞춘다. 운영에서는 https 여야 한다.
                .secure(request.isSecure())
                // 쿠키는 브라우저가 알아서 붙이므로 CSRF 를 막아야 한다. Strict 면 다른 사이트에서
                // 보낸 요청에는 실리지 않는다.
                .sameSite("Strict")
                // 갱신과 로그아웃에만 필요하므로 다른 API 에는 보내지 않는다.
                .path("/api/auth")
                .maxAge(maxAge)
                .build()
                .toString();
    }
}
