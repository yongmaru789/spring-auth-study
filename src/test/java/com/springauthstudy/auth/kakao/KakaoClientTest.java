package com.springauthstudy.auth.kakao;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.ExpectedCount.once;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withBadRequest;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.Jwts;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.function.Consumer;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.client.RestClient;

/** 진짜 카카오 대신 가짜 서버를 붙이고, 테스트용 RSA 키로 서명한 ID Token 으로 검증 규칙을 확인한다. */
class KakaoClientTest {

    private static final String TOKEN_URL = "https://kauth.kakao.com/oauth/token";
    private static final KeyPair KEY = Jwts.SIG.RS256.keyPair().build();

    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    private final KakaoClient client = new KakaoClient(
            new KakaoProperties("test-id", "test-secret", "http://localhost:8080/api/auth/kakao/callback"), builder);

    @Test
    void 인가_코드로_ID_Token을_받아_검증하고_사용자를_읽는다() {
        LinkedMultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "authorization_code");
        form.add("client_id", "test-id");
        form.add("redirect_uri", "http://localhost:8080/api/auth/kakao/callback");
        form.add("code", "auth-code");
        form.add("client_secret", "test-secret");
        server.expect(requestTo(TOKEN_URL))
                .andExpect(content().formData(form))
                .andRespond(withSuccess(tokenResponse(idToken(b -> {})), MediaType.APPLICATION_JSON));
        expectKeys();

        assertThat(client.fetchUser("auth-code", "nonce-1")).isEqualTo(new KakaoUser(123L, "라이언"));
        server.verify();
    }

    @Test
    void nonce가_다르면_실패() {
        assertRejected(idToken(b -> b.claim("nonce", "other")));
    }

    @Test
    void 다른_앱에게_발급된_토큰은_실패() {
        assertRejected(idToken(b -> b.claim("aud", "other-app")));
    }

    @Test
    void 발급자가_다르면_실패() {
        assertRejected(idToken(b -> b.issuer("https://evil.example.com")));
    }

    @Test
    void 만료된_토큰은_실패() {
        assertRejected(idToken(b -> b.expiration(Date.from(Instant.now().minusSeconds(600)))));
    }

    @Test
    void exp가_없는_토큰은_실패() {
        assertRejected(idToken(b -> b.expiration(null)));
    }

    @Test
    void 다른_키로_서명한_토큰은_실패() {
        KeyPair attacker = Jwts.SIG.RS256.keyPair().build();
        assertRejected(idToken(b -> b.signWith(attacker.getPrivate(), Jwts.SIG.RS256)));
    }

    @Test
    void RS256이_아닌_토큰은_실패() {
        SecretKey secret = Jwts.SIG.HS256.key().build();
        server.expect(requestTo(TOKEN_URL)).andRespond(withSuccess(
                tokenResponse(idToken(b -> b.signWith(secret))), MediaType.APPLICATION_JSON));

        assertFails("code", ErrorCode.KAKAO_LOGIN_FAILED);
    }

    @Test
    void 공개키는_한_번만_받아_다시_쓴다() {
        String response = tokenResponse(idToken(b -> {}));
        server.expect(requestTo(TOKEN_URL)).andRespond(withSuccess(response, MediaType.APPLICATION_JSON));
        server.expect(once(), requestTo(KakaoIdTokenVerifier.JWKS_URL))
                .andRespond(withSuccess(jwks(), MediaType.APPLICATION_JSON));
        server.expect(requestTo(TOKEN_URL)).andRespond(withSuccess(response, MediaType.APPLICATION_JSON));

        client.fetchUser("code", "nonce-1");
        client.fetchUser("code", "nonce-1");
        server.verify();
    }

    @Test
    void id_token이_없으면_502() {
        server.expect(requestTo(TOKEN_URL))
                .andRespond(withSuccess("{\"access_token\":\"a\"}", MediaType.APPLICATION_JSON));

        assertFails("code", ErrorCode.KAKAO_SERVER_ERROR);
    }

    @Test
    void 잘못된_코드는_로그인_실패() {
        server.expect(requestTo(TOKEN_URL)).andRespond(withBadRequest());

        assertFails("bad", ErrorCode.KAKAO_LOGIN_FAILED);
    }

    @Test
    void 카카오_장애는_502() {
        server.expect(requestTo(TOKEN_URL)).andRespond(withServerError());

        assertFails("code", ErrorCode.KAKAO_SERVER_ERROR);
    }

    @Test
    void 로그인_주소에_state와_nonce와_redirect_uri가_들어간다() {
        assertThat(client.authorizeUrl("abc", "xyz"))
                .startsWith("https://kauth.kakao.com/oauth/authorize?response_type=code")
                .contains("client_id=test-id", "state=abc", "nonce=xyz",
                        "redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Fapi%2Fauth%2Fkakao%2Fcallback");
    }

    private void assertRejected(String idToken) {
        server.expect(requestTo(TOKEN_URL))
                .andRespond(withSuccess(tokenResponse(idToken), MediaType.APPLICATION_JSON));
        expectKeys();

        assertFails("code", ErrorCode.KAKAO_LOGIN_FAILED);
    }

    private void assertFails(String code, ErrorCode expected) {
        assertThatThrownBy(() -> client.fetchUser(code, "nonce-1"))
                .isInstanceOfSatisfying(BusinessException.class,
                        e -> assertThat(e.getErrorCode()).isEqualTo(expected));
    }

    private void expectKeys() {
        server.expect(requestTo(KakaoIdTokenVerifier.JWKS_URL))
                .andRespond(withSuccess(jwks(), MediaType.APPLICATION_JSON));
    }

    /** 정상 토큰을 만든 뒤, 테스트마다 한 군데만 바꾼다. */
    private static String idToken(Consumer<JwtBuilder> change) {
        JwtBuilder token = Jwts.builder()
                .header().keyId("key-1").and()
                .issuer("https://kauth.kakao.com")
                .subject("123")
                .claim("aud", "test-id")
                .claim("nonce", "nonce-1")
                .claim("nickname", "라이언")
                .expiration(Date.from(Instant.now().plusSeconds(600)))
                .signWith(KEY.getPrivate(), Jwts.SIG.RS256);
        change.accept(token);
        return token.compact();
    }

    private static String tokenResponse(String idToken) {
        return "{\"access_token\":\"kakao-token\",\"id_token\":\"" + idToken + "\"}";
    }

    private static String jwks() {
        RSAPublicKey key = (RSAPublicKey) KEY.getPublic();
        return "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"key-1\",\"alg\":\"RS256\",\"use\":\"sig\","
                + "\"n\":\"" + base64(key.getModulus()) + "\",\"e\":\"" + base64(key.getPublicExponent()) + "\"}]}";
    }

    private static String base64(BigInteger value) {
        byte[] bytes = value.toByteArray();
        int from = bytes[0] == 0 ? 1 : 0;
        byte[] unsigned = java.util.Arrays.copyOfRange(bytes, from, bytes.length);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(unsigned);
    }
}
