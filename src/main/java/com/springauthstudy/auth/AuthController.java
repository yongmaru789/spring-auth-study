package com.springauthstudy.auth;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.member.Member;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.CookieValue;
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
    private final RefreshTokenCookie refreshTokenCookie;

    public AuthController(AuthService authService, TokenService tokenService,
                          LoginAttemptLimiter loginAttemptLimiter, RefreshTokenCookie refreshTokenCookie) {
        this.refreshTokenCookie = refreshTokenCookie;
        this.loginAttemptLimiter = loginAttemptLimiter;
        this.authService = authService;
        this.tokenService = tokenService;
    }

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest httpRequest,
                               HttpServletResponse response) {
        // X-Forwarded-For 헤더는 클라이언트가 마음대로 쓸 수 있어 읽지 않는다.
        Member member = loginAttemptLimiter.guard(request.email(), httpRequest.getRemoteAddr(),
                () -> authService.login(request.email(), request.password()));
        TokenPair tokens = tokenService.issue(member.getId(), member.getRole());
        response.addHeader(HttpHeaders.SET_COOKIE, refreshTokenCookie.issue(tokens.refreshToken(), httpRequest));
        return LoginResponse.of(member, tokens);
    }

    /** Access Token 이 만료됐을 때 Refresh Token 쿠키로 새 한 쌍을 받는다. */
    @PostMapping("/refresh")
    public AccessTokenResponse refresh(
            @CookieValue(name = RefreshTokenCookie.NAME, required = false) String refreshToken,
            HttpServletRequest request, HttpServletResponse response) {
        if (refreshToken == null) {
            throw new BusinessException(ErrorCode.INVALID_REFRESH_TOKEN);
        }
        TokenPair tokens = tokenService.refresh(refreshToken);
        response.addHeader(HttpHeaders.SET_COOKIE, refreshTokenCookie.issue(tokens.refreshToken(), request));
        return new AccessTokenResponse(tokens.accessToken(), tokens.expiresIn());
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@CookieValue(name = RefreshTokenCookie.NAME, required = false) String refreshToken,
                       HttpServletRequest request, HttpServletResponse response) {
        if (refreshToken != null) {
            tokenService.logout(refreshToken);
        }
        response.addHeader(HttpHeaders.SET_COOKIE, refreshTokenCookie.expire(request));
    }
}
