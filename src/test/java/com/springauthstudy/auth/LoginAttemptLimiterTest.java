package com.springauthstudy.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.global.exception.TooManyLoginAttemptsException;
import com.springauthstudy.member.Member;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

class LoginAttemptLimiterTest {

    /** 만료는 흉내 내지 않고 횟수만 센다. */
    static class InMemoryStore implements LoginAttemptStore {
        final Map<String, Long> data = new HashMap<>();

        @Override
        public Attempt increment(String key, Duration window) {
            return new Attempt(data.merge(key, 1L, Long::sum), window);
        }

        @Override
        public void decrement(String key) {
            data.computeIfPresent(key, (k, v) -> v - 1);
        }

        @Override
        public void delete(String key) {
            data.remove(key);
        }
    }

    final Member member = mock(Member.class);
    final LoginAttemptLimiter limiter = new LoginAttemptLimiter(new InMemoryStore(),
            new LoginLimitProperties(3, 5, Duration.ofMinutes(15)));

    final Supplier<Member> success = () -> member;
    final Supplier<Member> failure = () -> {
        throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
    };

    private void fail(String email, String ip) {
        assertThatThrownBy(() -> limiter.guard(email, ip, failure))
                .isExactlyInstanceOf(BusinessException.class);
    }

    private void assertBlocked(String email, String ip) {
        assertThatThrownBy(() -> limiter.guard(email, ip, success))
                .isInstanceOf(TooManyLoginAttemptsException.class);
    }

    @Test
    void 허용_횟수만큼_틀리면_맞는_비밀번호도_거부한다() {
        for (int i = 0; i < 3; i++) {
            fail("user@example.com", "1.1.1.1");
        }

        assertBlocked("user@example.com", "1.1.1.1");
    }

    @Test
    void 이메일_대소문자를_바꿔도_같은_횟수로_센다() {
        fail("user@example.com", "1.1.1.1");
        fail("USER@example.com", "1.1.1.1");
        fail("User@Example.com", "1.1.1.1");

        assertBlocked("user@example.com", "1.1.1.1");
    }

    @Test
    void 남이_틀려도_다른_IP의_본인은_로그인할_수_있다() {
        for (int i = 0; i < 3; i++) {
            fail("user@example.com", "6.6.6.6");
        }

        assertThat(limiter.guard("user@example.com", "1.1.1.1", success)).isSameAs(member);
    }

    @Test
    void 이메일을_바꿔_가며_틀려도_IP_한도에서_막힌다() {
        for (int i = 0; i < 5; i++) {
            fail("user" + i + "@example.com", "1.1.1.1");
        }

        assertBlocked("another@example.com", "1.1.1.1");
    }

    @Test
    void 성공하면_실패_횟수가_초기화된다() {
        fail("user@example.com", "1.1.1.1");
        fail("user@example.com", "1.1.1.1");
        limiter.guard("user@example.com", "1.1.1.1", success);

        fail("user@example.com", "1.1.1.1");
        fail("user@example.com", "1.1.1.1");
        assertThat(limiter.guard("user@example.com", "1.1.1.1", success)).isSameAs(member);
    }

    @Test
    void 성공한_로그인은_IP_한도를_소모하지_않는다() {
        for (int i = 0; i < 20; i++) {
            assertThat(limiter.guard("user@example.com", "1.1.1.1", success)).isSameAs(member);
        }
    }
}
