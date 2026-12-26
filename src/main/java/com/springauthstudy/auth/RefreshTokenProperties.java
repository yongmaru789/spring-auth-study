package com.springauthstudy.auth;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/** @param expiration Refresh Token 유효 시간 */
@ConfigurationProperties(prefix = "refresh-token")
public record RefreshTokenProperties(Duration expiration) {
}
