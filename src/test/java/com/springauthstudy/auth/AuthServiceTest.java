package com.springauthstudy.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.member.Member;
import com.springauthstudy.member.MemberRepository;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

class AuthServiceTest {

    MemberRepository memberRepository = mock(MemberRepository.class);
    PasswordEncoder passwordEncoder = spy(new BCryptPasswordEncoder());
    AuthService authService;
    Member member;

    @BeforeEach
    void setUp() {
        authService = new AuthService(memberRepository, passwordEncoder);
        member = Member.create("user@example.com", passwordEncoder.encode("password123!"), "철수");
    }

    @Test
    void 이메일과_비밀번호가_맞으면_회원을_돌려준다() {
        when(memberRepository.findByEmail("user@example.com")).thenReturn(Optional.of(member));

        assertThat(authService.login("User@Example.com", "password123!")).isSameAs(member);
    }

    @Test
    void 비밀번호가_틀리면_INVALID_CREDENTIALS() {
        when(memberRepository.findByEmail("user@example.com")).thenReturn(Optional.of(member));

        assertThatThrownBy(() -> authService.login("user@example.com", "wrong-password"))
                .isInstanceOfSatisfying(BusinessException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo(ErrorCode.INVALID_CREDENTIALS));
    }

    @Test
    void 없는_이메일도_같은_INVALID_CREDENTIALS_라서_구분할_수_없다() {
        when(memberRepository.findByEmail("nobody@example.com")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> authService.login("nobody@example.com", "password123!"))
                .isInstanceOfSatisfying(BusinessException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo(ErrorCode.INVALID_CREDENTIALS));
    }

    @Test
    void DB가_비슷한_이메일의_회원을_돌려줘도_거부한다() {
        // MySQL 의 악센트 무시 조회를 흉내 낸다.
        when(memberRepository.findByEmail("us\u00e9r@example.com")).thenReturn(Optional.of(member));

        assertThatThrownBy(() -> authService.login("us\u00e9r@example.com", "password123!"))
                .isInstanceOf(BusinessException.class);
    }

    @Test
    void 없는_이메일이어도_BCrypt_비교를_수행해_응답_시간을_맞춘다() {
        when(memberRepository.findByEmail("nobody@example.com")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> authService.login("nobody@example.com", "password123!"))
                .isInstanceOf(BusinessException.class);

        // 생성자에서 더미 해시를 만들 때는 encode 만 쓰므로, matches 호출은 로그인 시도 때문에 일어난 것이다.
        verify(passwordEncoder).matches(eq("password123!"), anyString());
    }
}
