package com.springauthstudy.auth;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * @param maxFailures      같은 (이메일, IP) 조합에 허용하는 실패 횟수
 * @param maxFailuresPerIp 한 IP 에 이메일을 바꿔 가며 허용하는 실패 횟수
 * @param window           횟수를 세는 시간. 첫 시도부터 잰다.
 */
@ConfigurationProperties(prefix = "login-limit")
public record LoginLimitProperties(int maxFailures, int maxFailuresPerIp, Duration window) {
}
