package com.springauthstudy.auth.kakao;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.springauthstudy.member.AuthProvider;
import com.springauthstudy.member.Member;
import com.springauthstudy.member.MemberRepository;
import com.springauthstudy.member.Role;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class KakaoLoginServiceTest {

    private final KakaoClient client = mock(KakaoClient.class);
    private final MemberRepository repository = mock(MemberRepository.class);
    private final KakaoLoginService service = new KakaoLoginService(client, repository);

    @Test
    void 처음_온_사용자는_이메일과_비밀번호_없이_가입한다() {
        when(client.fetchUser("code", "nonce")).thenReturn(new KakaoUser(123L, "가".repeat(30)));
        when(repository.findByProviderAndProviderId(AuthProvider.KAKAO, "123")).thenReturn(Optional.empty());
        when(repository.saveAndFlush(any())).thenAnswer(invocation -> invocation.getArgument(0));

        Member member = service.login("code", "nonce");

        assertThat(member.getProvider()).isEqualTo(AuthProvider.KAKAO);
        assertThat(member.getProviderId()).isEqualTo("123");
        assertThat(member.getEmail()).isNull();
        assertThat(member.getPassword()).isNull();
        assertThat(member.getRole()).isEqualTo(Role.USER);
        assertThat(member.getNickname()).hasSize(20);
    }

    @Test
    void 이미_가입한_사용자는_다시_만들지_않는다() {
        Member existing = Member.createKakao("123", "라이언");
        when(client.fetchUser("code", "nonce")).thenReturn(new KakaoUser(123L, "바뀐이름"));
        when(repository.findByProviderAndProviderId(AuthProvider.KAKAO, "123")).thenReturn(Optional.of(existing));

        assertThat(service.login("code", "nonce")).isSameAs(existing);
        verify(repository, never()).saveAndFlush(any());
    }
}
