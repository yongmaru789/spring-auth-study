package com.springauthstudy.admin;

import com.springauthstudy.member.MemberService;
import java.util.List;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** 관리자 전용 API. /api/admin/** 는 SecurityConfig 에서 ADMIN 권한만 통과시킨다. */
@RestController
@RequestMapping("/api/admin/members")
public class AdminMemberController {

    private final MemberService memberService;

    public AdminMemberController(MemberService memberService) {
        this.memberService = memberService;
    }

    @GetMapping
    public List<AdminMemberResponse> list(@RequestParam(defaultValue = "0") int page,
                                          @RequestParam(defaultValue = "20") int size) {
        return memberService.getMembers(page, size).stream().map(AdminMemberResponse::from).toList();
    }
}
