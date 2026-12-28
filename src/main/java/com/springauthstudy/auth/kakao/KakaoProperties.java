package com.springauthstudy.auth.kakao;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * @param clientId     REST API 키
 * @param clientSecret 콘솔에서 클라이언트 시크릿을 켠 경우에만 필요
 * @param redirectUri  로그인 후 카카오가 브라우저를 돌려보낼 주소
 */
@ConfigurationProperties(prefix = "kakao")
public record KakaoProperties(String clientId, String clientSecret, String redirectUri) {

    @Override
    public String toString() {
        return "KakaoProperties[clientId=****, clientSecret=****, redirectUri=" + redirectUri + "]";
    }
}
