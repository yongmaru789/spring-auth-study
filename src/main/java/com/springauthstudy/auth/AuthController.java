package com.springauthstudy.auth;

import com.springauthstudy.global.security.JwtProvider;
import com.springauthstudy.member.Member;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;
    private final JwtProvider jwtProvider;

    public AuthController(AuthService authService, JwtProvider jwtProvider) {
        this.authService = authService;
        this.jwtProvider = jwtProvider;
    }

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request) {
        Member member = authService.login(request.email(), request.password());
        String accessToken = jwtProvider.createAccessToken(member.getId());
        return LoginResponse.of(member, accessToken, jwtProvider.getExpiresInSeconds());
    }
}
