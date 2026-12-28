package com.springauthstudy.auth;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.global.security.JwtProvider;
import com.springauthstudy.member.Member;
import com.springauthstudy.member.MemberRepository;
import com.springauthstudy.member.Role;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/** Access Token + Refresh Token 한 쌍의 발급, 갱신, 폐기. */
@Service
public class TokenService {

    private static final Logger log = LoggerFactory.getLogger(TokenService.class);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final JwtProvider jwtProvider;
    private final RefreshTokenStore store;
    private final RefreshTokenProperties properties;
    private final MemberRepository memberRepository;

    public TokenService(JwtProvider jwtProvider, RefreshTokenStore store,
                        RefreshTokenProperties properties, MemberRepository memberRepository) {
        this.jwtProvider = jwtProvider;
        this.store = store;
        this.properties = properties;
        this.memberRepository = memberRepository;
    }

    /** 로그인 성공 시. 새 토큰 묶음이 시작된다. */
    public TokenPair issue(Long memberId, Role role) {
        String refreshToken = newRefreshToken();
        store.create(hash(refreshToken), memberId, properties.expiration());
        return pair(memberId, role, refreshToken);
    }

    /**
     * Refresh Token 을 새 한 쌍으로 교체한다(rotation). 이미 교체된 토큰이 다시 오면
     * 누군가 복사해 둔 것이다. 누가 진짜인지 서버는 알 수 없으므로 묶음을 통째로 폐기해
     * 양쪽 모두 다시 로그인하게 한다. 응답은 다른 실패와 같게 둔다.
     */
    public TokenPair refresh(String refreshToken) {
        String newRefreshToken = newRefreshToken();
        String newHash = hash(newRefreshToken);
        RefreshTokenStore.Rotation rotation = store.rotate(hash(refreshToken), newHash, properties.expiration());

        if (rotation.status() == RefreshTokenStore.Status.REUSED) {
            log.warn("리프레시 토큰 재사용 감지, 해당 로그인의 토큰을 모두 폐기: memberId={}", rotation.memberId());
            throw new BusinessException(ErrorCode.INVALID_REFRESH_TOKEN);
        }
        if (rotation.status() == RefreshTokenStore.Status.UNKNOWN) {
            // 토큰 값은 남기지 않는다. 로그를 본 사람이 그대로 쓸 수 있다.
            log.warn("유효하지 않은 리프레시 토큰으로 갱신 시도");
            throw new BusinessException(ErrorCode.INVALID_REFRESH_TOKEN);
        }
        // 토큰은 살아 있어도 그사이 회원이 사라졌다면 새 토큰을 내주지 않는다.
        // 권한도 여기서 DB 의 최신 값으로 다시 읽는다. 권한 변경이 갱신 시점에 반영된다.
        Member member = memberRepository.findById(rotation.memberId()).orElse(null);
        if (member == null) {
            store.revoke(newHash);
            throw new BusinessException(ErrorCode.INVALID_REFRESH_TOKEN);
        }
        return pair(member.getId(), member.getRole(), newRefreshToken);
    }

    /** 로그아웃. 없거나 이미 만료된 토큰이어도 에러 없이 끝낸다(결과는 어차피 "로그아웃된 상태"). */
    public void logout(String refreshToken) {
        store.revoke(hash(refreshToken));
    }

    private TokenPair pair(Long memberId, Role role, String refreshToken) {
        return new TokenPair(jwtProvider.createAccessToken(memberId, role), refreshToken,
                jwtProvider.getExpiresInSeconds());
    }

    /**
     * 추측이 불가능한 값이어야 하므로 SecureRandom 으로 256비트를 뽑는다.
     * (java.util.Random 은 결과를 예측할 수 있어 토큰에 쓰면 안 된다.)
     */
    private String newRefreshToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** 저장소에는 원문 대신 SHA-256 해시를 둔다. 저장소가 유출돼도 그 값으로는 토큰을 쓸 수 없다. */
    static String hash(String token) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
