package com.springauthstudy.member;

/** 가입 결과. 비밀번호(해시 포함)는 절대 내려주지 않는다. */
public record SignupResponse(Long id, String email, String nickname) {

    public static SignupResponse from(Member member) {
        return new SignupResponse(member.getId(), member.getEmail(), member.getNickname());
    }
}
