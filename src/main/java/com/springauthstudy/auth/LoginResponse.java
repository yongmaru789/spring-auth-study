package com.springauthstudy.auth;

import com.springauthstudy.member.Member;

/** 로그인 결과. 토큰 발급은 단계 4에서 여기에 추가된다. */
public record LoginResponse(Long id, String email, String nickname) {

    public static LoginResponse from(Member member) {
        return new LoginResponse(member.getId(), member.getEmail(), member.getNickname());
    }
}
