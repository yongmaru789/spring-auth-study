package com.springauthstudy.auth.kakao;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.springauthstudy.auth.RefreshTokenCookie;
import com.springauthstudy.auth.TokenPair;
import com.springauthstudy.auth.TokenService;
import com.springauthstudy.global.config.SecurityConfig;
import com.springauthstudy.global.security.JwtProvider;
import com.springauthstudy.member.Member;
import com.springauthstudy.member.Role;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/** 실제 SecurityConfig 를 올려, 토큰 없이 들어올 수 있는지와 state 검사를 함께 본다. */
@WebMvcTest(KakaoAuthController.class)
@Import({SecurityConfig.class, JwtProvider.class, RefreshTokenCookie.class})
class KakaoAuthControllerTest {

    @Autowired
    MockMvc mockMvc;

    @MockitoBean
    KakaoClient kakaoClient;

    @MockitoBean
    KakaoLoginService kakaoLoginService;

    @MockitoBean
    TokenService tokenService;

    private Cookie stateCookie(String value) {
        return new Cookie(KakaoAuthController.STATE_COOKIE, value);
    }

    @Test
    void 로그인_시작은_state_쿠키를_심고_카카오로_보낸다() throws Exception {
        when(kakaoClient.authorizeUrl(anyString(), anyString())).thenReturn("https://kauth.kakao.com/oauth/authorize");

        mockMvc.perform(get("/api/auth/kakao/login"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "https://kauth.kakao.com/oauth/authorize"))
                .andExpect(cookie().httpOnly(KakaoAuthController.STATE_COOKIE, true))
                .andExpect(cookie().maxAge(KakaoAuthController.STATE_COOKIE, 300))
                .andExpect(cookie().httpOnly(KakaoAuthController.NONCE_COOKIE, true))
                .andExpect(cookie().maxAge(KakaoAuthController.NONCE_COOKIE, 300));
    }

    @Test
    void state가_일치하면_우리_토큰을_발급한다() throws Exception {
        Member member = mock(Member.class);
        when(member.getId()).thenReturn(3L);
        when(member.getNickname()).thenReturn("라이언");
        when(member.getRole()).thenReturn(Role.USER);
        when(kakaoLoginService.login("auth-code", "nonce-1")).thenReturn(member);
        when(tokenService.issue(3L, Role.USER)).thenReturn(new TokenPair("access", "refresh", 1800L));

        mockMvc.perform(get("/api/auth/kakao/callback?code=auth-code&state=abc").cookie(stateCookie("abc"), new Cookie(KakaoAuthController.NONCE_COOKIE, "nonce-1")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("access"))
                .andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andExpect(cookie().value("refresh_token", "refresh"))
                .andExpect(cookie().httpOnly("refresh_token", true))
                .andExpect(cookie().maxAge(KakaoAuthController.STATE_COOKIE, 0))
                .andExpect(cookie().maxAge(KakaoAuthController.NONCE_COOKIE, 0));
    }

    @Test
    void state가_다르면_400이고_카카오를_부르지_않는다() throws Exception {
        mockMvc.perform(get("/api/auth/kakao/callback?code=auth-code&state=attacker").cookie(stateCookie("abc")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_OAUTH_STATE"));
        verifyNoInteractions(kakaoLoginService, tokenService);
    }

    @Test
    void state_쿠키가_없으면_400() throws Exception {
        mockMvc.perform(get("/api/auth/kakao/callback?code=auth-code&state=abc"))
                .andExpect(status().isBadRequest());
        verifyNoInteractions(kakaoLoginService);
    }

    @Test
    void 동의를_취소하면_401() throws Exception {
        mockMvc.perform(get("/api/auth/kakao/callback?error=access_denied&state=abc").cookie(stateCookie("abc")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("KAKAO_LOGIN_FAILED"));
    }
}
