package com.springauthstudy.member;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/members")
public class MemberController {

    private final MemberService memberService;

    public MemberController(MemberService memberService) {
        this.memberService = memberService;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public SignupResponse signup(@Valid @RequestBody SignupRequest request) {
        Member member = memberService.signup(request.email(), request.password(), request.nickname());
        return SignupResponse.from(member);
    }

    /** 토큰의 주인(내 정보). 인증된 요청에서만 도달한다. */
    @GetMapping("/me")
    public SignupResponse me(@AuthenticationPrincipal Long memberId) {
        return SignupResponse.from(memberService.getMember(memberId));
    }
}
