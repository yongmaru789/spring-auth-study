package com.springauthstudy.global.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
public class PasswordConfig {

    /**
     * BCrypt 는 호출할 때마다 임의의 salt 를 만들어 해시에 포함시킨다.
     * 같은 비밀번호도 매번 다른 해시가 나오고, 검증은 encoder.matches() 로 한다.
     * 기본 cost(10)는 해시 1회에 약 0.1초가 걸리도록 일부러 느리게 만든 값이다.
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
