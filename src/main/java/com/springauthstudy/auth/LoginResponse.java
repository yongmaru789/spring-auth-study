package com.springauthstudy.auth;

import com.springauthstudy.member.Member;

/**
 * 로그인 결과. Refresh Token 은 여기에 싣지 않고 HttpOnly 쿠키로 보낸다.
 *
 * @param accessToken  Authorization: Bearer 뒤에 붙여 보낼 JWT (짧게 산다)
 * @param expiresIn    accessToken 의 유효 시간(초)
 */
public record LoginResponse(Long id, String email, String nickname,
                            String accessToken, long expiresIn) {

    public static LoginResponse of(Member member, TokenPair tokens) {
        return new LoginResponse(member.getId(), member.getEmail(), member.getNickname(),
                tokens.accessToken(), tokens.expiresIn());
    }

    @Override
    public String toString() {
        return "LoginResponse[id=" + id + ", accessToken=****]";
    }
}
