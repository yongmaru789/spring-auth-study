package com.springauthstudy.auth.kakao;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.util.UriComponentsBuilder;

/** 카카오 서버와 주고받는 HTTP 요청을 모아 둔다. */
@Component
public class KakaoClient {

    private static final Logger log = LoggerFactory.getLogger(KakaoClient.class);

    private static final String AUTHORIZE_URL = "https://kauth.kakao.com/oauth/authorize";
    private static final String TOKEN_URL = "https://kauth.kakao.com/oauth/token";
    private static final String USER_URL = "https://kapi.kakao.com/v2/user/me";

    private final KakaoProperties properties;
    private final RestClient restClient;

    @Autowired
    public KakaoClient(KakaoProperties properties) {
        this(properties, RestClient.builder().requestFactory(timeoutRequestFactory()));
    }

    KakaoClient(KakaoProperties properties, RestClient.Builder builder) {
        // 설정이 빠졌으면 첫 로그인이 아니라 기동할 때 알 수 있게 한다.
        if (!StringUtils.hasText(properties.clientId())) {
            throw new IllegalStateException("kakao.client-id 가 없습니다. application-local.yml 을 확인하세요.");
        }
        this.properties = properties;
        this.restClient = builder.build();
    }

    /** 카카오가 느리거나 멈춰도 요청 스레드가 무한정 붙잡히지 않게 한다. */
    private static SimpleClientHttpRequestFactory timeoutRequestFactory() {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(3));
        factory.setReadTimeout(Duration.ofSeconds(5));
        return factory;
    }

    /** 브라우저를 보낼 카카오 로그인 화면 주소. */
    public String authorizeUrl(String state) {
        return UriComponentsBuilder.fromUriString(AUTHORIZE_URL)
                .queryParam("response_type", "code")
                .queryParam("client_id", "{clientId}")
                .queryParam("redirect_uri", "{redirectUri}")
                .queryParam("state", "{state}")
                .encode()
                .buildAndExpand(properties.clientId(), properties.redirectUri(), state)
                .toUriString();
    }

    /** 인가 코드로 카카오 토큰을 받고, 그 토큰으로 사용자를 확인한다. 카카오 토큰은 저장하지 않는다. */
    public KakaoUser fetchUser(String code) {
        try {
            return requestUser(requestAccessToken(code));
        } catch (RestClientResponseException e) {
            // 카카오의 에러 본문(KOE 코드)은 원인 파악에 필요하다. 요청에 실은 비밀값은 남기지 않는다.
            log.warn("카카오 응답 오류: status={}, body={}",
                    e.getStatusCode(), e.getResponseBodyAsString(StandardCharsets.UTF_8));
            throw new BusinessException(e.getStatusCode().is4xxClientError()
                    ? ErrorCode.KAKAO_LOGIN_FAILED : ErrorCode.KAKAO_SERVER_ERROR);
        } catch (RestClientException e) {
            log.warn("카카오 통신 실패: {}", e.getClass().getSimpleName());
            throw new BusinessException(ErrorCode.KAKAO_SERVER_ERROR);
        }
    }

    private String requestAccessToken(String code) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "authorization_code");
        form.add("client_id", properties.clientId());
        form.add("redirect_uri", properties.redirectUri());
        form.add("code", code);
        if (StringUtils.hasText(properties.clientSecret())) {
            form.add("client_secret", properties.clientSecret());
        }

        TokenResponse response = restClient.post()
                .uri(TOKEN_URL)
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form)
                .retrieve()
                .body(TokenResponse.class);
        if (response == null || response.accessToken() == null) {
            throw new BusinessException(ErrorCode.KAKAO_SERVER_ERROR);
        }
        return response.accessToken();
    }

    private KakaoUser requestUser(String accessToken) {
        UserResponse response = restClient.get()
                .uri(USER_URL)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                .retrieve()
                .body(UserResponse.class);
        if (response == null || response.id() == null) {
            throw new BusinessException(ErrorCode.KAKAO_SERVER_ERROR);
        }
        Account account = response.account();
        String nickname = (account == null || account.profile() == null) ? null : account.profile().nickname();
        return new KakaoUser(response.id(), nickname);
    }

    record TokenResponse(@JsonProperty("access_token") String accessToken) {

    @Override
    public String toString() {
        return "TokenResponse[accessToken=****]";
    }
    }

    record UserResponse(Long id, @JsonProperty("kakao_account") Account account) {
    }

    record Account(Profile profile) {
    }

    record Profile(String nickname) {
    }
}
