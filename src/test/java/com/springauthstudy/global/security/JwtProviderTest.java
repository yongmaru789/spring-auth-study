package com.springauthstudy.global.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.member.Role;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import java.time.Duration;
import java.util.Date;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

class JwtProviderTest {

    // 둘 다 테스트 전용 Base64 키(48바이트). 서로 다른 값이다.
    static final String SECRET = "dGVzdC1vbmx5LWp3dC1zZWNyZXQta2V5LWZvci11bml0LXRlc3Rz";
    static final String OTHER_SECRET = "b3RoZXItdGVzdC1vbmx5LWtleS1mb3ItZm9yZ2VkLXRva2Vucy14eHg=";

    private JwtProvider provider(String secret, Duration expiration) {
        return new JwtProvider(new JwtProperties(secret, expiration));
    }

    private void assertErrorCode(Runnable action, ErrorCode expected) {
        assertThatThrownBy(action::run)
                .isInstanceOf(BusinessException.class)
                .extracting(e -> ((BusinessException) e).getErrorCode())
                .isEqualTo(expected);
    }

    @Test
    void 발급한_토큰에서_회원_id를_꺼낸다() {
        JwtProvider provider = provider(SECRET, Duration.ofMinutes(30));

        String token = provider.createAccessToken(42L, Role.USER);

        assertThat(provider.parse(token).memberId()).isEqualTo(42L);
    }

    @Test
    void 만료된_토큰은_TOKEN_EXPIRED() {
        JwtProvider provider = provider(SECRET, Duration.ofSeconds(-10));
        String token = provider.createAccessToken(1L, Role.USER);

        assertErrorCode(() -> provider.parse(token).memberId(), ErrorCode.TOKEN_EXPIRED);
    }

    @Test
    void 다른_키로_서명된_토큰은_INVALID_TOKEN() {
        String forged = provider(OTHER_SECRET, Duration.ofMinutes(30)).createAccessToken(1L, Role.USER);

        assertErrorCode(() -> provider(SECRET, Duration.ofMinutes(30)).parse(forged).memberId(), ErrorCode.INVALID_TOKEN);
    }

    @Test
    void payload를_바꾼_토큰은_INVALID_TOKEN() {
        JwtProvider provider = provider(SECRET, Duration.ofMinutes(30));
        String[] parts = provider.createAccessToken(1L, Role.USER).split("\\.");
        // payload 만 다른 회원(id=2)의 것으로 바꿔 끼운다. 서명은 그대로라 맞지 않아야 한다.
        String otherPayload = provider.createAccessToken(2L, Role.USER).split("\\.")[1];
        String tampered = parts[0] + "." + otherPayload + "." + parts[2];

        assertErrorCode(() -> provider.parse(tampered).memberId(), ErrorCode.INVALID_TOKEN);
    }

    @Test
    void 형식이_아닌_문자열은_INVALID_TOKEN() {
        JwtProvider provider = provider(SECRET, Duration.ofMinutes(30));

        assertErrorCode(() -> provider.parse("not-a-jwt").memberId(), ErrorCode.INVALID_TOKEN);
    }

    @Test
    void 키가_비어_있으면_기동_단계에서_실패한다() {
        assertThatThrownBy(() -> provider("", Duration.ofMinutes(30)))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void 토큰에_권한이_담긴다() {
        JwtProvider provider = provider(SECRET, Duration.ofMinutes(30));

        assertThat(provider.parse(provider.createAccessToken(1L, Role.ADMIN)).role()).isEqualTo(Role.ADMIN);
        assertThat(provider.parse(provider.createAccessToken(1L, Role.USER)).role()).isEqualTo(Role.USER);
    }

    @Test
    void 권한_정보가_없는_토큰은_INVALID_TOKEN() {
        // 정상 서명이지만 role 이 없는 토큰(권한 도입 전에 발급된 토큰 등)은 받아들이지 않는다.
        SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(SECRET));
        String noRole = Jwts.builder().subject("1").expiration(new Date(System.currentTimeMillis() + 60_000))
                .signWith(key).compact();

        assertErrorCode(() -> provider(SECRET, Duration.ofMinutes(30)).parse(noRole), ErrorCode.INVALID_TOKEN);
    }

    @Test
    void 모르는_권한_값이_든_토큰은_INVALID_TOKEN() {
        SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(SECRET));
        String unknownRole = Jwts.builder().subject("1").claim("role", "SUPERUSER")
                .expiration(new Date(System.currentTimeMillis() + 60_000)).signWith(key).compact();

        assertErrorCode(() -> provider(SECRET, Duration.ofMinutes(30)).parse(unknownRole), ErrorCode.INVALID_TOKEN);
    }
}
