package com.springauthstudy.auth;

import com.springauthstudy.member.Member;

/**
 * 로그인 결과.
 *
 * @param accessToken  Authorization: Bearer 뒤에 붙여 보낼 JWT (짧게 산다)
 * @param refreshToken accessToken 이 만료됐을 때 새 토큰을 받기 위한 값 (길게 산다)
 * @param expiresIn    accessToken 의 유효 시간(초)
 */
public record LoginResponse(Long id, String email, String nickname,
                            String accessToken, String refreshToken, long expiresIn) {

    public static LoginResponse of(Member member, TokenPair tokens) {
        return new LoginResponse(member.getId(), member.getEmail(), member.getNickname(),
                tokens.accessToken(), tokens.refreshToken(), tokens.expiresIn());
    }

    @Override
    public String toString() {
        return "LoginResponse[id=" + id + ", accessToken=****, refreshToken=****]";
    }
}
