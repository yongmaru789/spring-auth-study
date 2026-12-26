package com.springauthstudy.global.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import java.time.Duration;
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

        String token = provider.createAccessToken(42L);

        assertThat(provider.getMemberId(token)).isEqualTo(42L);
    }

    @Test
    void 만료된_토큰은_TOKEN_EXPIRED() {
        JwtProvider provider = provider(SECRET, Duration.ofSeconds(-10));
        String token = provider.createAccessToken(1L);

        assertErrorCode(() -> provider.getMemberId(token), ErrorCode.TOKEN_EXPIRED);
    }

    @Test
    void 다른_키로_서명된_토큰은_INVALID_TOKEN() {
        String forged = provider(OTHER_SECRET, Duration.ofMinutes(30)).createAccessToken(1L);

        assertErrorCode(() -> provider(SECRET, Duration.ofMinutes(30)).getMemberId(forged), ErrorCode.INVALID_TOKEN);
    }

    @Test
    void payload를_바꾼_토큰은_INVALID_TOKEN() {
        JwtProvider provider = provider(SECRET, Duration.ofMinutes(30));
        String[] parts = provider.createAccessToken(1L).split("\\.");
        // payload 만 다른 회원(id=2)의 것으로 바꿔 끼운다. 서명은 그대로라 맞지 않아야 한다.
        String otherPayload = provider.createAccessToken(2L).split("\\.")[1];
        String tampered = parts[0] + "." + otherPayload + "." + parts[2];

        assertErrorCode(() -> provider.getMemberId(tampered), ErrorCode.INVALID_TOKEN);
    }

    @Test
    void 형식이_아닌_문자열은_INVALID_TOKEN() {
        JwtProvider provider = provider(SECRET, Duration.ofMinutes(30));

        assertErrorCode(() -> provider.getMemberId("not-a-jwt"), ErrorCode.INVALID_TOKEN);
    }

    @Test
    void 키가_비어_있으면_기동_단계에서_실패한다() {
        assertThatThrownBy(() -> provider("", Duration.ofMinutes(30)))
                .isInstanceOf(IllegalStateException.class);
    }
}
