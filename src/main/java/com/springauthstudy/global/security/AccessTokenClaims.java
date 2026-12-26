package com.springauthstudy.global.security;

import com.springauthstudy.member.Role;

/** 검증을 통과한 Access Token 이 담고 있던 정보. */
public record AccessTokenClaims(Long memberId, Role role) {
}
