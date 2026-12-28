package com.springauthstudy.auth;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.member.Member;
import com.springauthstudy.member.MemberRepository;
import java.util.Locale;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private final MemberRepository memberRepository;
    private final PasswordEncoder passwordEncoder;

    /**
     * 없는 이메일일 때 대신 비교할 가짜 해시. 실제 회원의 해시와 같은 cost 로 만들어 둔다.
     */
    private final String dummyHash;

    public AuthService(MemberRepository memberRepository, PasswordEncoder passwordEncoder) {
        this.memberRepository = memberRepository;
        this.passwordEncoder = passwordEncoder;
        this.dummyHash = passwordEncoder.encode("timing-equalizer-not-a-real-password");
    }

    // 트랜잭션을 걸지 않는다. BCrypt 비교(약 0.1초) 동안 DB 커넥션을 붙잡고 있을 이유가 없다.
    public Member login(String email, String rawPassword) {
        String normalized = email.toLowerCase(Locale.ROOT);
        // MySQL 의 기본 정렬 규칙은 악센트를 무시해 'usér@' 로 조회해도 'user@' 회원이 나온다.
        // 그대로 두면 철자를 바꿔 가며 시도 횟수 제한을 피할 수 있으므로 정확히 같은 이메일만 인정한다.
        Member member = memberRepository.findByEmail(normalized)
                .filter(found -> found.getEmail().equals(normalized))
                .orElse(null);

        // 이메일이 없어도 BCrypt 비교를 똑같이 한 번 수행한다.
        // 건너뛰면 "없는 이메일 = 즉시 응답, 있는 이메일 = 0.1초 뒤 응답"이라
        // 응답 시간만 재도 가입된 이메일을 알아낼 수 있다.
        String hashToCompare = (member != null) ? member.getPassword() : dummyHash;
        boolean passwordMatches = passwordEncoder.matches(rawPassword, hashToCompare);

        // 이메일이 없는 경우와 비밀번호가 틀린 경우를 같은 예외(같은 응답)로 합친다.
        if (member == null || !passwordMatches) {
            throw new BusinessException(ErrorCode.INVALID_CREDENTIALS);
        }
        return member;
    }
}
