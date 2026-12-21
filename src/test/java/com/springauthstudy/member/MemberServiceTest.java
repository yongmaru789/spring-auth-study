package com.springauthstudy.member;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@ExtendWith(MockitoExtension.class)
class MemberServiceTest {

    @Mock
    MemberRepository memberRepository;

    // 해시는 목이 아니라 진짜 BCrypt 로 만들어서, 저장되는 값이 정말 해시인지 확인한다.
    @Spy
    PasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    @InjectMocks
    MemberService memberService;

    @Test
    void 가입하면_비밀번호는_해시로_저장되고_이메일은_소문자가_된다() {
        when(memberRepository.existsByEmail("user@example.com")).thenReturn(false);
        when(memberRepository.saveAndFlush(any(Member.class))).thenAnswer(inv -> inv.getArgument(0));

        memberService.signup("User@Example.com", "password123!", "철수");

        ArgumentCaptor<Member> captor = ArgumentCaptor.forClass(Member.class);
        verify(memberRepository).saveAndFlush(captor.capture());
        Member saved = captor.getValue();
        assertThat(saved.getEmail()).isEqualTo("user@example.com");
        assertThat(saved.getPassword()).isNotEqualTo("password123!").startsWith("$2");
        assertThat(passwordEncoder.matches("password123!", saved.getPassword())).isTrue();
    }

    @Test
    void 같은_비밀번호도_해시는_매번_다르다() {
        String first = passwordEncoder.encode("password123!");
        String second = passwordEncoder.encode("password123!");

        assertThat(first).isNotEqualTo(second);
        assertThat(passwordEncoder.matches("password123!", first)).isTrue();
        assertThat(passwordEncoder.matches("password123!", second)).isTrue();
    }

    @Test
    void 이미_있는_이메일이면_저장하지_않고_중복_예외를_던진다() {
        when(memberRepository.existsByEmail("user@example.com")).thenReturn(true);

        assertThatThrownBy(() -> memberService.signup("user@example.com", "password123!", "철수"))
                .isInstanceOfSatisfying(BusinessException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo(ErrorCode.DUPLICATE_EMAIL));
        verify(memberRepository, never()).saveAndFlush(any());
    }

    @Test
    void 동시_가입으로_DB_UNIQUE_제약에_걸려도_중복_예외로_바꾼다() {
        when(memberRepository.existsByEmail("user@example.com")).thenReturn(false);
        when(memberRepository.saveAndFlush(any(Member.class)))
                .thenThrow(new DataIntegrityViolationException("Duplicate entry"));

        assertThatThrownBy(() -> memberService.signup("user@example.com", "password123!", "철수"))
                .isInstanceOfSatisfying(BusinessException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo(ErrorCode.DUPLICATE_EMAIL));
    }
}
