package com.springauthstudy.auth.kakao;

import com.springauthstudy.member.AuthProvider;
import com.springauthstudy.member.Member;
import com.springauthstudy.member.MemberRepository;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

@Service
public class KakaoLoginService {

    private static final String DEFAULT_NICKNAME = "카카오사용자";
    private static final int NICKNAME_MAX_LENGTH = 20;

    private final KakaoClient kakaoClient;
    private final MemberRepository memberRepository;

    public KakaoLoginService(KakaoClient kakaoClient, MemberRepository memberRepository) {
        this.kakaoClient = kakaoClient;
        this.memberRepository = memberRepository;
    }

    // 트랜잭션을 걸지 않는다. 카카오 응답을 기다리는 동안 DB 커넥션을 붙잡지 않기 위해서다.
    /** 처음 온 카카오 사용자는 가입시키고, 이미 있으면 그 회원을 돌려준다. */
    public Member login(String code, String nonce) {
        KakaoUser user = kakaoClient.fetchUser(code, nonce);
        String providerId = String.valueOf(user.id());
        return memberRepository.findByProviderAndProviderId(AuthProvider.KAKAO, providerId)
                .orElseGet(() -> register(providerId, user.nickname()));
    }

    private Member register(String providerId, String nickname) {
        try {
            return memberRepository.saveAndFlush(Member.createKakao(providerId, toNickname(nickname)));
        } catch (DataIntegrityViolationException e) {
            // 같은 사용자의 첫 로그인이 동시에 들어온 경우. 먼저 가입된 회원을 쓴다.
            return memberRepository.findByProviderAndProviderId(AuthProvider.KAKAO, providerId)
                    .orElseThrow(() -> e);
        }
    }

    private String toNickname(String nickname) {
        if (!StringUtils.hasText(nickname)) {
            return DEFAULT_NICKNAME;
        }
        // 글자(code point) 단위로 잘라 이모지가 반으로 쪼개지지 않게 한다.
        if (nickname.codePointCount(0, nickname.length()) <= NICKNAME_MAX_LENGTH) {
            return nickname;
        }
        return nickname.substring(0, nickname.offsetByCodePoints(0, NICKNAME_MAX_LENGTH));
    }
}
