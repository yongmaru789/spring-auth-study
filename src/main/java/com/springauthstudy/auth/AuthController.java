package com.springauthstudy.auth;

import com.springauthstudy.member.Member;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;
    private final TokenService tokenService;

    private final LoginAttemptLimiter loginAttemptLimiter;

    public AuthController(AuthService authService, TokenService tokenService,
                          LoginAttemptLimiter loginAttemptLimiter) {
        this.loginAttemptLimiter = loginAttemptLimiter;
        this.authService = authService;
        this.tokenService = tokenService;
    }

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest) {
        // X-Forwarded-For 헤더는 클라이언트가 마음대로 쓸 수 있어 읽지 않는다.
        Member member = loginAttemptLimiter.guard(request.email(), httpRequest.getRemoteAddr(),
                () -> authService.login(request.email(), request.password()));
        return LoginResponse.of(member, tokenService.issue(member.getId(), member.getRole()));
    }

    /** Access Token 이 만료됐을 때 Refresh Token 으로 새 한 쌍을 받는다. */
    @PostMapping("/refresh")
    public TokenPair refresh(@Valid @RequestBody RefreshRequest request) {
        return tokenService.refresh(request.refreshToken());
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@Valid @RequestBody RefreshRequest request) {
        tokenService.logout(request.refreshToken());
    }
}
