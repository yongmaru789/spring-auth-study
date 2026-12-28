package com.springauthstudy.auth;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.global.exception.TooManyLoginAttemptsException;
import com.springauthstudy.global.log.LogMasks;
import com.springauthstudy.member.Member;
import java.util.Locale;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * 비밀번호 대입 공격을 늦춘다.
 *
 * 이메일만으로 세면 남이 일부러 틀려서 내 계정을 잠글 수 있으므로 (이메일, IP) 로 센다.
 * 이메일을 바꿔 가며 시도하는 공격은 IP 별 횟수로 막는다.
 * 없는 이메일도 똑같이 세야 한다. 가입된 이메일만 잠기면 가입 여부가 드러난다.
 */
@Component
public class LoginAttemptLimiter {

    private static final Logger log = LoggerFactory.getLogger(LoginAttemptLimiter.class);

    private final LoginAttemptStore store;
    private final LoginLimitProperties properties;

    public LoginAttemptLimiter(LoginAttemptStore store, LoginLimitProperties properties) {
        this.store = store;
        this.properties = properties;
    }

    public Member guard(String email, String ip, Supplier<Member> login) {
        String pairKey = "pair:" + TokenService.hash(email.toLowerCase(Locale.ROOT) + "|" + ip);
        String ipKey = "ip:" + ip;

        // "확인하고, 실패하면 센다"가 아니라 "먼저 세고 확인한다".
        // 반대로 하면 동시에 보낸 수백 건이 모두 0회인 상태를 보고 통과한다.
        LoginAttemptStore.Attempt pair = store.increment(pairKey, properties.window());
        if (pair.count() > properties.maxFailures()) {
            throw blocked(email, ip, pair);
        }
        LoginAttemptStore.Attempt perIp = store.increment(ipKey, properties.window());
        if (perIp.count() > properties.maxFailuresPerIp()) {
            store.decrement(pairKey);
            throw blocked(email, ip, perIp);
        }

        Member member;
        try {
            member = login.get();
        } catch (BusinessException e) {
            if (e.getErrorCode() == ErrorCode.INVALID_CREDENTIALS) {
                log.warn("로그인 실패: email={}, ip={}", LogMasks.email(email), ip);
            }
            throw e;
        }

        // 성공한 시도는 실패가 아니므로 되돌린다. IP 는 여러 사람이 함께 쓸 수 있어 1 만 뺀다.
        store.delete(pairKey);
        store.decrement(ipKey);
        log.info("로그인 성공: memberId={}, ip={}", member.getId(), ip);
        return member;
    }

    private TooManyLoginAttemptsException blocked(String email, String ip, LoginAttemptStore.Attempt attempt) {
        log.warn("로그인 차단: email={}, ip={}", LogMasks.email(email), ip);
        return new TooManyLoginAttemptsException(attempt.ttl());
    }
}
