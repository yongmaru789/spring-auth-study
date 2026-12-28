package com.springauthstudy.global.config;

import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.global.response.ErrorResponse;
import com.springauthstudy.auth.LoginLimitProperties;
import com.springauthstudy.auth.RefreshTokenProperties;
import com.springauthstudy.auth.kakao.KakaoProperties;
import com.springauthstudy.global.security.JwtAuthenticationFilter;
import com.springauthstudy.global.security.JwtProperties;
import com.springauthstudy.global.security.JwtProvider;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import tools.jackson.databind.json.JsonMapper;

@Configuration
@EnableConfigurationProperties({JwtProperties.class, RefreshTokenProperties.class, KakaoProperties.class,
        LoginLimitProperties.class})
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, JwtProvider jwtProvider, JsonMapper jsonMapper)
            throws Exception {
        http
                // 세션/쿠키를 쓰지 않고 매 요청의 토큰으로만 인증하므로 CSRF 방어와 세션이 필요 없다.
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.POST, "/api/members", "/api/auth/login",
                                "/api/auth/refresh", "/api/auth/logout").permitAll()
                        // 카카오 로그인의 시작과 복귀는 브라우저 이동(GET)이라 토큰이 없다.
                        .requestMatchers(HttpMethod.GET, "/api/auth/kakao/login", "/api/auth/kakao/callback").permitAll()
                        // 관리자 전용. 일반 회원 토큰이면 필터를 통과해도 여기서 403 이 된다.
                        .requestMatchers("/api/admin/**").hasRole("ADMIN")
                        .anyRequest().authenticated())
                .exceptionHandling(e -> e
                        .authenticationEntryPoint((request, response, ex) -> {
                            Object reason = request.getAttribute("jwt.authError");
                            ErrorCode code = (reason instanceof ErrorCode c) ? c : ErrorCode.UNAUTHORIZED;
                            write(response, jsonMapper, code);
                        })
                        .accessDeniedHandler((request, response, ex) -> write(response, jsonMapper, ErrorCode.FORBIDDEN)))
                .addFilterBefore(new JwtAuthenticationFilter(jwtProvider), UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    private void write(HttpServletResponse response, JsonMapper jsonMapper, ErrorCode code) throws IOException {
        response.setStatus(code.getStatus().value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        jsonMapper.writeValue(response.getWriter(), ErrorResponse.of(code));
    }
}
