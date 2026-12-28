package com.springauthstudy.auth.kakao;

import com.springauthstudy.auth.LoginResponse;
import com.springauthstudy.auth.RefreshTokenCookie;
import com.springauthstudy.auth.TokenPair;
import com.springauthstudy.auth.TokenService;
import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.member.Member;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth/kakao")
public class KakaoAuthController {

    static final String STATE_COOKIE = "kakao_oauth_state";
    static final String NONCE_COOKIE = "kakao_oidc_nonce";

    private static final SecureRandom RANDOM = new SecureRandom();

    private final KakaoClient kakaoClient;
    private final KakaoLoginService kakaoLoginService;
    private final TokenService tokenService;
    private final RefreshTokenCookie refreshTokenCookie;

    public KakaoAuthController(KakaoClient kakaoClient, KakaoLoginService kakaoLoginService,
                               TokenService tokenService, RefreshTokenCookie refreshTokenCookie) {
        this.refreshTokenCookie = refreshTokenCookie;
        this.kakaoClient = kakaoClient;
        this.kakaoLoginService = kakaoLoginService;
        this.tokenService = tokenService;
    }

    /** state 와 nonce 를 만들어 이 브라우저의 쿠키에 심고, 카카오 로그인 화면으로 보낸다. */
    @GetMapping("/login")
    public ResponseEntity<Void> login(HttpServletRequest request) {
        String state = randomValue();
        String nonce = randomValue();

        return ResponseEntity.status(HttpStatus.FOUND)
                .header(HttpHeaders.SET_COOKIE, oauthCookie(STATE_COOKIE, state, Duration.ofMinutes(5), request))
                .header(HttpHeaders.SET_COOKIE, oauthCookie(NONCE_COOKIE, nonce, Duration.ofMinutes(5), request))
                .location(URI.create(kakaoClient.authorizeUrl(state, nonce)))
                .build();
    }

    @GetMapping("/callback")
    public LoginResponse callback(@RequestParam(required = false) String code,
                                  @RequestParam(required = false) String state,
                                  @CookieValue(name = STATE_COOKIE, required = false) String savedState,
                                  @CookieValue(name = NONCE_COOKIE, required = false) String nonce,
                                  HttpServletRequest request, HttpServletResponse response) {
        // 성공하든 실패하든 state 와 nonce 는 한 번만 쓴다.
        response.addHeader(HttpHeaders.SET_COOKIE, oauthCookie(STATE_COOKIE, "", Duration.ZERO, request));
        response.addHeader(HttpHeaders.SET_COOKIE, oauthCookie(NONCE_COOKIE, "", Duration.ZERO, request));

        // 다른 무엇보다 먼저 확인한다. 쿠키와 다르면 이 브라우저가 시작한 로그인이 아니다.
        if (!matches(savedState, state)) {
            throw new BusinessException(ErrorCode.INVALID_OAUTH_STATE);
        }
        // 사용자가 동의 화면에서 취소하면 code 없이 error 만 온다.
        if (code == null || code.isBlank()) {
            throw new BusinessException(ErrorCode.KAKAO_LOGIN_FAILED);
        }

        Member member = kakaoLoginService.login(code, nonce);
        TokenPair tokens = tokenService.issue(member.getId(), member.getRole());
        response.addHeader(HttpHeaders.SET_COOKIE, refreshTokenCookie.issue(tokens.refreshToken(), request));
        return LoginResponse.of(member, tokens);
    }

    private String randomValue() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private boolean matches(String expected, String actual) {
        return expected != null && !expected.isEmpty() && actual != null
                && MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                        actual.getBytes(StandardCharsets.UTF_8));
    }

    private String oauthCookie(String name, String value, Duration maxAge, HttpServletRequest request) {
        return ResponseCookie.from(name, value)
                .httpOnly(true)
                .secure(request.isSecure())
                // Lax: 카카오에서 돌아오는 최상위 GET 이동에는 쿠키가 실린다. Strict 면 실리지 않는다.
                .sameSite("Lax")
                .path("/api/auth/kakao")
                .maxAge(maxAge)
                .build()
                .toString();
    }
}
