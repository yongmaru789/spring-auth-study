package com.springauthstudy.global.security;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * @param secret                Base64 로 인코딩된 HMAC 서명 키 (32바이트 이상). application-local.yml 에서 온다.
 * @param accessTokenExpiration Access Token 유효 시간
 */
@ConfigurationProperties(prefix = "jwt")
public record JwtProperties(String secret, Duration accessTokenExpiration) {

    @Override
    public String toString() {
        return "JwtProperties[secret=****, accessTokenExpiration=" + accessTokenExpiration + "]";
    }
}
