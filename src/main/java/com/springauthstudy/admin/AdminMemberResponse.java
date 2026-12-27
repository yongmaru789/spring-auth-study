package com.springauthstudy.admin;

import com.springauthstudy.member.AuthProvider;
import com.springauthstudy.member.Member;
import com.springauthstudy.member.Role;
import java.time.LocalDateTime;

/** 관리자 화면용 회원 정보. 비밀번호(해시 포함)는 관리자에게도 내려주지 않는다. */
public record AdminMemberResponse(Long id, String email, String nickname, Role role, AuthProvider provider,
                                  LocalDateTime createdAt) {

    public static AdminMemberResponse from(Member member) {
        return new AdminMemberResponse(member.getId(), member.getEmail(), member.getNickname(),
                member.getRole(), member.getProvider(), member.getCreatedAt());
    }
}
