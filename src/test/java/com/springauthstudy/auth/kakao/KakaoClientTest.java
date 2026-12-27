package com.springauthstudy.auth.kakao;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withBadRequest;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.RestClient;

/** 진짜 카카오 대신 가짜 서버를 붙여, 무엇을 보내고 응답을 어떻게 읽는지 확인한다. */
class KakaoClientTest {

    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    private final KakaoClient client = new KakaoClient(
            new KakaoProperties("test-id", "test-secret", "http://localhost:8080/api/auth/kakao/callback"), builder);

    @Test
    void 인가_코드를_토큰으로_바꾸고_사용자를_읽는다() {
        LinkedMultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "authorization_code");
        form.add("client_id", "test-id");
        form.add("redirect_uri", "http://localhost:8080/api/auth/kakao/callback");
        form.add("code", "auth-code");
        form.add("client_secret", "test-secret");
        server.expect(requestTo("https://kauth.kakao.com/oauth/token"))
                .andExpect(content().formData(form))
                .andRespond(withSuccess("{\"access_token\":\"kakao-token\",\"expires_in\":100}",
                        MediaType.APPLICATION_JSON));
        server.expect(requestTo("https://kapi.kakao.com/v2/user/me"))
                .andExpect(header("Authorization", "Bearer kakao-token"))
                .andRespond(withSuccess(
                        "{\"id\":123,\"kakao_account\":{\"profile\":{\"nickname\":\"라이언\"}}}",
                        MediaType.APPLICATION_JSON));

        assertThat(client.fetchUser("auth-code")).isEqualTo(new KakaoUser(123L, "라이언"));
        server.verify();
    }

    @Test
    void 잘못된_코드는_로그인_실패() {
        server.expect(requestTo("https://kauth.kakao.com/oauth/token")).andRespond(withBadRequest());

        assertThatThrownBy(() -> client.fetchUser("bad"))
                .isInstanceOfSatisfying(BusinessException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo(ErrorCode.KAKAO_LOGIN_FAILED));
    }

    @Test
    void 카카오_장애는_502() {
        server.expect(requestTo("https://kauth.kakao.com/oauth/token")).andRespond(withServerError());

        assertThatThrownBy(() -> client.fetchUser("code"))
                .isInstanceOfSatisfying(BusinessException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo(ErrorCode.KAKAO_SERVER_ERROR));
    }

    @Test
    void 로그인_주소에_state와_redirect_uri가_들어간다() {
        assertThat(client.authorizeUrl("abc"))
                .startsWith("https://kauth.kakao.com/oauth/authorize?response_type=code")
                .contains("client_id=test-id", "state=abc",
                        "redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fapi%2Fauth%2Fkakao%2Fcallback");
    }
}
