package com.springauthstudy.auth;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.global.exception.TooManyLoginAttemptsException;
import com.springauthstudy.member.Member;
import com.springauthstudy.member.Role;
import jakarta.servlet.http.Cookie;
import java.time.Duration;
import java.util.function.Supplier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

// 이 테스트는 컨트롤러·검증·예외 처리만 본다. 인증 필터는 끄고, 보안 동작은 SecurityTest 에서 따로 검증한다.
@WebMvcTest(AuthController.class)
@AutoConfigureMockMvc(addFilters = false)
class AuthControllerTest {

    @TestConfiguration
    static class CookieConfig {
        @Bean
        RefreshTokenCookie refreshTokenCookie() {
            return new RefreshTokenCookie(new RefreshTokenProperties(Duration.ofDays(14)));
        }
    }

    @Autowired
    MockMvc mockMvc;

    @MockitoBean
    AuthService authService;

    @MockitoBean
    TokenService tokenService;

    @MockitoBean
    LoginAttemptLimiter loginAttemptLimiter;

    // 제한기는 넘겨받은 로그인을 그대로 실행하는 것으로 둔다. 제한 규칙은 LoginAttemptLimiterTest 에서 본다.
    @BeforeEach
    void passThroughLimiter() {
        when(loginAttemptLimiter.guard(any(), any(), any()))
                .thenAnswer(invocation -> invocation.<Supplier<Member>>getArgument(2).get());
    }

    private String body(String email, String password) {
        return "{\"email\":\"%s\",\"password\":\"%s\"}".formatted(email, password);
    }

    @Test
    void 로그인에_성공하면_200과_회원정보를_주고_비밀번호는_없다() throws Exception {
        Member member = mock(Member.class);
        when(member.getId()).thenReturn(1L);
        when(member.getEmail()).thenReturn("user@example.com");
        when(member.getNickname()).thenReturn("철수");
        when(member.getRole()).thenReturn(Role.USER);
        when(authService.login(any(), any())).thenReturn(member);
        when(tokenService.issue(1L, Role.USER)).thenReturn(new TokenPair("access-value", "refresh-value", 1800L));

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body("user@example.com", "password123!")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("user@example.com"))
                .andExpect(jsonPath("$.accessToken").value("access-value"))
                .andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andExpect(cookie().value("refresh_token", "refresh-value"))
                .andExpect(cookie().httpOnly("refresh_token", true))
                .andExpect(cookie().sameSite("refresh_token", "Strict"))
                .andExpect(cookie().path("refresh_token", "/api/auth"))
                .andExpect(cookie().maxAge("refresh_token", 14 * 24 * 60 * 60))
                .andExpect(jsonPath("$.expiresIn").value(1800))
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void 자격_증명이_틀리면_401() throws Exception {
        when(authService.login(any(), any()))
                .thenThrow(new BusinessException(ErrorCode.INVALID_CREDENTIALS));

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body("user@example.com", "wrong")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"));
    }

    @Test
    void 시도_횟수를_넘으면_429와_Retry_After() throws Exception {
        doThrow(new TooManyLoginAttemptsException(Duration.ofMillis(90_500)))
                .when(loginAttemptLimiter).guard(any(), any(), any());

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body("user@example.com", "password123!")))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "91"))
                .andExpect(jsonPath("$.code").value("TOO_MANY_LOGIN_ATTEMPTS"));
    }

    @Test
    void 비밀번호가_비어_있으면_401이_아니라_400() throws Exception {
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body("user@example.com", "")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors[0].field").value("password"));
    }

    @Test
    void 쿠키의_리프레시_토큰으로_새_토큰을_받는다() throws Exception {
        when(tokenService.refresh("old")).thenReturn(new TokenPair("new-access", "new-refresh", 1800L));

        mockMvc.perform(post("/api/auth/refresh").cookie(new Cookie("refresh_token", "old")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").value("new-access"))
                .andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andExpect(cookie().value("refresh_token", "new-refresh"));
    }

    @Test
    void 리프레시_토큰이_유효하지_않으면_401() throws Exception {
        when(tokenService.refresh(any())).thenThrow(new BusinessException(ErrorCode.INVALID_REFRESH_TOKEN));

        mockMvc.perform(post("/api/auth/refresh").cookie(new Cookie("refresh_token", "bad")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_REFRESH_TOKEN"));
    }

    @Test
    void 리프레시_쿠키가_없으면_401() throws Exception {
        mockMvc.perform(post("/api/auth/refresh"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_REFRESH_TOKEN"));
        verifyNoInteractions(tokenService);
    }

    @Test
    void 로그아웃하면_204이고_쿠키를_지운다() throws Exception {
        mockMvc.perform(post("/api/auth/logout").cookie(new Cookie("refresh_token", "any")))
                .andExpect(status().isNoContent())
                .andExpect(cookie().maxAge("refresh_token", 0));
        verify(tokenService).logout("any");
    }

    @Test
    void 쿠키_없이_로그아웃해도_204() throws Exception {
        mockMvc.perform(post("/api/auth/logout"))
                .andExpect(status().isNoContent());
        verifyNoInteractions(tokenService);
    }
}
