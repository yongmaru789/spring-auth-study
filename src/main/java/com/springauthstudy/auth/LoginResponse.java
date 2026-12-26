package com.springauthstudy.auth;

import com.springauthstudy.member.Member;

/**
 * 로그인 결과.
 *
 * @param accessToken Authorization: Bearer 뒤에 붙여 보낼 JWT
 * @param expiresIn   accessToken 의 남은 유효 시간(초)
 */
public record LoginResponse(Long id, String email, String nickname, String accessToken, long expiresIn) {

    public static LoginResponse of(Member member, String accessToken, long expiresIn) {
        return new LoginResponse(member.getId(), member.getEmail(), member.getNickname(), accessToken, expiresIn);
    }
}
