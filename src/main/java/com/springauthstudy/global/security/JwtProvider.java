package com.springauthstudy.global.security;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.member.Role;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import java.util.Date;
import javax.crypto.SecretKey;
import org.springframework.stereotype.Component;

/**
 * Access Token 의 발급과 검증을 맡는다.
 * 토큰은 서명만 되어 있고 암호화되지는 않는다. payload 는 누구나 읽을 수 있으므로 비밀번호 같은 값은 넣지 않는다.
 */
@Component
public class JwtProvider {

    private final SecretKey key;
    private final long expirationMillis;

    public JwtProvider(JwtProperties properties) {
        if (properties.secret() == null || properties.secret().isBlank()) {
            // 키가 없으면 조용히 약한 기본값으로 뜨는 대신 기동 자체를 막는다.
            throw new IllegalStateException("jwt.secret 이 설정되지 않았습니다. application-local.yml 을 확인하세요.");
        }
        // 32바이트(256비트) 미만이면 라이브러리가 WeakKeyException 으로 기동을 막는다.
        this.key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(properties.secret()));
        this.expirationMillis = properties.accessTokenExpiration().toMillis();
    }

    public String createAccessToken(Long memberId, Role role) {
        Date now = new Date();
        return Jwts.builder()
                .subject(String.valueOf(memberId))
                // 권한을 토큰에 넣어 두면 요청마다 DB 를 조회하지 않아도 된다.
                // 대신 권한이 바뀌어도 이 토큰이 만료(또는 갱신)될 때까지는 옛 권한이 쓰인다.
                .claim("role", role.name())
                .issuedAt(now)
                .expiration(new Date(now.getTime() + expirationMillis))
                .signWith(key)
                .compact();
    }

    /** 서명과 만료를 검증하고 회원 id 와 권한을 돌려준다. 실패하면 BusinessException. */
    public AccessTokenClaims parse(String token) {
        try {
            Claims claims = Jwts.parser().verifyWith(key).build()
                    .parseSignedClaims(token)
                    .getPayload();
            String role = claims.get("role", String.class);
            if (role == null) {
                // valueOf(null)은 NPE 라서 500 이 된다. 권한 없는 토큰은 위조/구형 토큰으로 보고 거부한다.
                throw new BusinessException(ErrorCode.INVALID_TOKEN);
            }
            return new AccessTokenClaims(Long.valueOf(claims.getSubject()), Role.valueOf(role));
        } catch (ExpiredJwtException e) {
            throw new BusinessException(ErrorCode.TOKEN_EXPIRED);
        } catch (JwtException | IllegalArgumentException e) {
            // 서명 불일치, 형식 오류, subject 가 숫자가 아님, role 이 없거나 모르는 값 등
            throw new BusinessException(ErrorCode.INVALID_TOKEN);
        }
    }

    public long getExpiresInSeconds() {
        return expirationMillis / 1000;
    }
}
