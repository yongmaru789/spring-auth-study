package com.springauthstudy.global.security;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.springauthstudy.global.config.SecurityConfig;
import com.springauthstudy.member.Member;
import com.springauthstudy.member.MemberController;
import com.springauthstudy.member.MemberService;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

/** 실제 SecurityConfig 와 JwtProvider 를 올려 "토큰이 있어야 들어간다"는 규칙을 검증한다. */
@WebMvcTest(MemberController.class)
@Import({SecurityConfig.class, JwtProvider.class})
class SecurityTest {

    @Autowired
    MockMvc mockMvc;

    @Autowired
    JwtProvider jwtProvider;

    @MockitoBean
    MemberService memberService;

    @Test
    void 토큰_없이_보호된_경로를_부르면_401_UNAUTHORIZED() throws Exception {
        mockMvc.perform(get("/api/members/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void 위조된_토큰이면_401_INVALID_TOKEN() throws Exception {
        mockMvc.perform(get("/api/members/me").header(HttpHeaders.AUTHORIZATION, "Bearer abc.def.ghi"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_TOKEN"));
    }

    @Test
    void 만료된_토큰이면_401_TOKEN_EXPIRED() throws Exception {
        String expired = new JwtProvider(new JwtProperties(JwtProviderTest.SECRET, Duration.ofSeconds(-10)))
                .createAccessToken(1L);

        mockMvc.perform(get("/api/members/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + expired))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("TOKEN_EXPIRED"));
    }

    @Test
    void 유효한_토큰이면_내_정보를_준다() throws Exception {
        Member member = mock(Member.class);
        when(member.getId()).thenReturn(7L);
        when(member.getEmail()).thenReturn("me@example.com");
        when(member.getNickname()).thenReturn("나");
        when(memberService.getMember(7L)).thenReturn(member);

        mockMvc.perform(get("/api/members/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + jwtProvider.createAccessToken(7L)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("me@example.com"));
    }

    @Test
    void Bearer_형식이_아니면_토큰이_있어도_인증되지_않는다() throws Exception {
        mockMvc.perform(get("/api/members/me")
                        .header(HttpHeaders.AUTHORIZATION, jwtProvider.createAccessToken(7L)))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void 회원가입은_토큰_없이도_들어갈_수_있다() throws Exception {
        // 일부러 잘못된 본문을 보낸다. 400(검증 실패)이 나왔다는 건 인증 단계는 통과해 컨트롤러까지 갔다는 뜻이다.
        mockMvc.perform(post("/api/members")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"bad\",\"password\":\"x\",\"nickname\":\"\"}"))
                .andExpect(status().isBadRequest());
    }
}
