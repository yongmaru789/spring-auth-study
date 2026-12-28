package com.springauthstudy.auth.kakao;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwsHeader;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwk;
import io.jsonwebtoken.security.Jwks;
import java.security.Key;
import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/** 카카오가 준 ID Token 이 진짜이고, 우리 앱의 이번 로그인을 위한 것인지 확인한다. */
class KakaoIdTokenVerifier {

    private static final Logger log = LoggerFactory.getLogger(KakaoIdTokenVerifier.class);

    private static final String ISSUER = "https://kauth.kakao.com";
    static final String JWKS_URL = "https://kauth.kakao.com/.well-known/jwks.json";
    /** 모르는 kid 가 와도 이 간격 안에는 다시 받지 않는다. 카카오는 잦은 조회를 차단할 수 있다. */
    private static final Duration REFRESH_INTERVAL = Duration.ofMinutes(1);

    private final String clientId;
    private final RestClient restClient;

    private Map<String, PublicKey> keys = Map.of();
    private Instant fetchedAt = Instant.MIN;

    KakaoIdTokenVerifier(String clientId, RestClient restClient) {
        this.clientId = clientId;
        this.restClient = restClient;
    }

    KakaoUser verify(String idToken, String expectedNonce) {
        try {
            Claims claims = Jwts.parser()
                    .keyLocator(header -> findKey((JwsHeader) header))
                    .requireIssuer(ISSUER)
                    .requireAudience(clientId)
                    .clockSkewSeconds(60)
                    .build()
                    .parseSignedClaims(idToken)
                    .getPayload();

            // exp 가 아예 없는 토큰은 라이브러리가 통과시키므로 직접 확인한다.
            if (claims.getExpiration() == null) {
                throw new JwtException("exp 없음");
            }
            // 이 브라우저가 시작한 로그인에서 나온 토큰인지 확인한다. 가로챈 토큰의 재사용을 막는다.
            if (expectedNonce == null || !expectedNonce.equals(claims.get("nonce", String.class))) {
                throw new JwtException("nonce 불일치");
            }
            return new KakaoUser(Long.parseLong(claims.getSubject()), claims.get("nickname", String.class));
        } catch (JwtException | IllegalArgumentException | ClassCastException e) {
            // 토큰 원문은 남기지 않는다.
            log.warn("카카오 ID Token 검증 실패: {}", e.getClass().getSimpleName());
            throw new BusinessException(ErrorCode.KAKAO_LOGIN_FAILED);
        }
    }

    private Key findKey(JwsHeader header) {
        // 토큰이 주장하는 알고리즘을 그대로 믿지 않는다.
        if (!"RS256".equals(header.getAlgorithm())) {
            throw new JwtException("허용하지 않는 알고리즘");
        }
        PublicKey key = publicKey(header.getKeyId());
        if (key == null) {
            throw new JwtException("알 수 없는 kid");
        }
        return key;
    }

    /** 공개키는 메모리에 보관하고, 모르는 kid 가 오면(카카오의 키 교체) 다시 받는다. */
    private synchronized PublicKey publicKey(String kid) {
        if (kid == null) {
            return null;
        }
        if (!keys.containsKey(kid) && Instant.now().isAfter(fetchedAt.plus(REFRESH_INTERVAL))) {
            keys = fetchKeys();
            fetchedAt = Instant.now();
        }
        return keys.get(kid);
    }

    private Map<String, PublicKey> fetchKeys() {
        try {
            String json = restClient.get().uri(JWKS_URL).retrieve().body(String.class);
            return Jwks.setParser().build().parse(json).getKeys().stream()
                    .filter(jwk -> jwk.getId() != null && jwk.toKey() instanceof PublicKey)
                    .collect(Collectors.toMap(Jwk::getId, jwk -> (PublicKey) jwk.toKey()));
        } catch (RestClientException | JwtException | IllegalArgumentException e) {
            log.warn("카카오 공개키 조회 실패: {}", e.getClass().getSimpleName());
            throw new BusinessException(ErrorCode.KAKAO_SERVER_ERROR);
        }
    }
}
