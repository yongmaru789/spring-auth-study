package com.springauthstudy.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.springauthstudy.global.exception.BusinessException;
import com.springauthstudy.global.exception.ErrorCode;
import com.springauthstudy.global.security.JwtProperties;
import com.springauthstudy.global.security.JwtProvider;
import com.springauthstudy.member.Member;
import com.springauthstudy.member.MemberRepository;
import com.springauthstudy.member.Role;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class TokenServiceTest {

    static final String SECRET = "dGVzdC1vbmx5LWp3dC1zZWNyZXQta2V5LWZvci11bml0LXRlc3Rz";

    /** Redis 대신 쓰는 메모리 저장소. 만료는 흉내 내지 않는다. */
    static class InMemoryStore implements RefreshTokenStore {
        record Entry(Long memberId, String family) {
        }

        final Map<String, Entry> tokens = new HashMap<>();
        final Map<String, String> families = new HashMap<>();

        @Override
        public void create(String tokenHash, Long memberId, Duration ttl) {
            tokens.put(tokenHash, new Entry(memberId, tokenHash));
            families.put(tokenHash, tokenHash);
        }

        @Override
        public Rotation rotate(String oldHash, String newHash, Duration ttl) {
            Entry entry = tokens.get(oldHash);
            if (entry == null || !families.containsKey(entry.family())) {
                return new Rotation(Status.UNKNOWN, null);
            }
            if (!families.get(entry.family()).equals(oldHash)) {
                families.remove(entry.family());
                return new Rotation(Status.REUSED, entry.memberId());
            }
            tokens.put(newHash, entry);
            families.put(entry.family(), newHash);
            return new Rotation(Status.ROTATED, entry.memberId());
        }

        @Override
        public void revoke(String tokenHash) {
            Entry entry = tokens.remove(tokenHash);
            if (entry != null) {
                families.remove(entry.family());
            }
        }
    }

    InMemoryStore store;
    MemberRepository memberRepository;
    Member member;
    JwtProvider jwtProvider;
    TokenService service;

    @BeforeEach
    void setUp() {
        store = new InMemoryStore();
        memberRepository = mock(MemberRepository.class);
        jwtProvider = new JwtProvider(new JwtProperties(SECRET, Duration.ofMinutes(30)));
        service = new TokenService(jwtProvider, store, new RefreshTokenProperties(Duration.ofDays(14)), memberRepository);
        member = mock(Member.class);
        when(member.getId()).thenReturn(1L);
        when(member.getRole()).thenReturn(Role.USER);
        when(memberRepository.findById(1L)).thenReturn(Optional.of(member));
    }

    @Test
    void 발급하면_액세스_토큰은_회원을_가리키고_리프레시_토큰은_해시로_저장된다() {
        TokenPair pair = service.issue(1L, Role.USER);

        assertThat(jwtProvider.parse(pair.accessToken()).memberId()).isEqualTo(1L);
        // 저장소에는 원문이 아니라 해시가 들어 있어야 한다.
        assertThat(store.tokens).doesNotContainKey(pair.refreshToken());
        assertThat(store.tokens).containsKey(TokenService.hash(pair.refreshToken()));
    }

    @Test
    void 발급할_때마다_다른_리프레시_토큰이_나온다() {
        assertThat(service.issue(1L, Role.USER).refreshToken()).isNotEqualTo(service.issue(1L, Role.USER).refreshToken());
    }

    @Test
    void 갱신하면_새_토큰이_나오고_옛_리프레시_토큰은_못_쓴다() {
        TokenPair first = service.issue(1L, Role.USER);

        TokenPair second = service.refresh(first.refreshToken());

        assertThat(second.refreshToken()).isNotEqualTo(first.refreshToken());
        assertThatThrownBy(() -> service.refresh(first.refreshToken()))
                .isInstanceOf(BusinessException.class)
                .extracting(e -> ((BusinessException) e).getErrorCode())
                .isEqualTo(ErrorCode.INVALID_REFRESH_TOKEN);
    }

    @Test
    void 교체된_토큰이_다시_오면_그_뒤에_발급된_토큰까지_폐기한다() {
        TokenPair first = service.issue(1L, Role.USER);
        TokenPair second = service.refresh(first.refreshToken());
        TokenPair third = service.refresh(second.refreshToken());

        assertThatThrownBy(() -> service.refresh(first.refreshToken()))
                .isInstanceOf(BusinessException.class);

        assertThatThrownBy(() -> service.refresh(third.refreshToken()))
                .isInstanceOf(BusinessException.class);
    }

    @Test
    void 재사용을_감지해도_다른_로그인의_토큰은_살아_있다() {
        TokenPair phone = service.issue(1L, Role.USER);
        TokenPair laptop = service.issue(1L, Role.USER);
        service.refresh(phone.refreshToken());

        assertThatThrownBy(() -> service.refresh(phone.refreshToken()))
                .isInstanceOf(BusinessException.class);

        assertThat(service.refresh(laptop.refreshToken()).accessToken()).isNotBlank();
    }

    @Test
    void 교체_전_토큰으로_로그아웃해도_최신_토큰까지_폐기된다() {
        TokenPair first = service.issue(1L, Role.USER);
        TokenPair second = service.refresh(first.refreshToken());

        service.logout(first.refreshToken());

        assertThatThrownBy(() -> service.refresh(second.refreshToken()))
                .isInstanceOf(BusinessException.class);
    }

    @Test
    void 모르는_리프레시_토큰은_거부한다() {
        assertThatThrownBy(() -> service.refresh("never-issued"))
                .isInstanceOf(BusinessException.class)
                .extracting(e -> ((BusinessException) e).getErrorCode())
                .isEqualTo(ErrorCode.INVALID_REFRESH_TOKEN);
    }

    @Test
    void 회원이_사라졌으면_갱신을_거부한다() {
        TokenPair pair = service.issue(1L, Role.USER);
        when(memberRepository.findById(1L)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.refresh(pair.refreshToken()))
                .isInstanceOf(BusinessException.class)
                .extracting(e -> ((BusinessException) e).getErrorCode())
                .isEqualTo(ErrorCode.INVALID_REFRESH_TOKEN);
    }

    @Test
    void 로그아웃하면_그_리프레시_토큰으로_갱신할_수_없다() {
        TokenPair pair = service.issue(1L, Role.USER);

        service.logout(pair.refreshToken());

        assertThatThrownBy(() -> service.refresh(pair.refreshToken()))
                .isInstanceOf(BusinessException.class);
    }

    @Test
    void 없는_토큰으로_로그아웃해도_에러가_나지_않는다() {
        service.logout("never-issued");
    }

    @Test
    void 갱신하면_권한을_DB의_최신_값으로_다시_읽는다() {
        TokenPair first = service.issue(1L, Role.USER);
        // 그사이 이 회원이 관리자로 승격됐다고 가정한다.
        when(member.getRole()).thenReturn(Role.ADMIN);

        TokenPair refreshed = service.refresh(first.refreshToken());

        assertThat(jwtProvider.parse(first.accessToken()).role()).isEqualTo(Role.USER);
        assertThat(jwtProvider.parse(refreshed.accessToken()).role()).isEqualTo(Role.ADMIN);
    }
}
