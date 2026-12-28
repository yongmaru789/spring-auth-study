# spring-auth-study

Spring Boot로 직접 구현하며 학습한 인증/인가: 회원가입, 비밀번호 로그인, JWT(Access/Refresh Token), 카카오 소셜 로그인

## 기술 스택

- Java 21, Gradle(Wrapper), Spring Boot 4.0.11
- Spring Security, JJWT
- MySQL 8.4, Redis 7 (둘 다 Docker), Flyway

## 학습 로드맵 (전 단계 완료)

| 단계 | 주제 |
|---|---|
| 0 | 기초 개념: 인증/인가(401과 403), HTTP 무상태, 세션과 토큰 비교, 비밀번호 해시 |
| 1 | 프로젝트 세팅: Spring Boot, Gradle, DB 연결, 설정 파일 분리, 공통 응답/예외 형식 |
| 2 | 회원가입: 엔티티, 입력 검증, BCrypt, 중복 방지(DB UNIQUE 제약) |
| 3 | 비밀번호 로그인: PasswordEncoder 검증, 실패 응답, 응답 시간 맞추기 |
| 4 | JWT Access Token: 발급/검증, 인증 필터, SecurityFilterChain, 401/403 처리 |
| 5 | Refresh Token: Redis 저장, 재발급 시 교체, 재사용 탐지, 로그아웃, HttpOnly 쿠키 |
| 6 | 인가: 역할(Role)별 접근 제한 |
| 7 | 카카오 로그인: 인가 코드 흐름, state/nonce, ID Token 검증 |
| 8 | 보강: 로그인 시도 제한, 로그에 비밀번호 안 남기기 |

## 로컬 실행

1. 설정 파일 만들기
   ```bash
   cp .env.example .env
   cp src/main/resources/application-local.yml.example src/main/resources/application-local.yml
   ```
   두 파일의 `change-me` 값을 채운다. DB 계정 값은 두 파일이 서로 같아야 한다. JWT 키와 카카오 키는 아래 설명을 참고한다.
2. Docker Desktop을 켠 뒤 MySQL과 Redis 실행
   ```bash
   docker compose up -d
   ```
3. 애플리케이션 실행 (`local` 프로필 자동 적용, `http://localhost:8080`)
   ```bash
   ./gradlew bootRun
   ```

테스트는 MySQL, Redis 없이 실행된다.

```bash
./gradlew test
```

- MySQL은 호스트 `3307` 포트로 열린다 (PC에 이미 설치된 MySQL의 3306과 겹치지 않도록).
- `6379` 포트를 다른 Redis가 쓰고 있으면 다른 포트로 띄우고 앱에 알려 준다.
  ```bash
  docker compose up -d mysql
  docker run -d --rm --name spring-auth-study-redis-tmp -p 127.0.0.1:6380:6379 redis:7-alpine
  SPRING_DATA_REDIS_PORT=6380 ./gradlew bootRun
  ```

## 카카오 로그인 설정

[카카오 개발자 콘솔](https://developers.kakao.com)에서 앱을 만들고 다음을 설정한다.

| 항목 | 값 |
|---|---|
| 카카오 로그인 | ON |
| OpenID Connect | ON (꺼져 있으면 ID Token이 오지 않아 로그인이 실패한다) |
| Redirect URI | `http://localhost:8080/api/auth/kakao/callback` |
| 동의항목 | 닉네임 (동의하지 않으면 `카카오사용자`로 가입된다) |

REST API 키는 `kakao.client-id`에, 클라이언트 시크릿은 `kakao.client-secret`에 넣는다(시크릿을 끈 경우 지운다).

브라우저에서 `http://localhost:8080/api/auth/kakao/login`을 열면 로그인이 시작된다.

## API

| 메서드 | 경로 | 설명 | 인증 |
|---|---|---|---|
| POST | `/api/members` | 회원가입 (`email`, `password`, `nickname`) | 없음 |
| POST | `/api/auth/login` | 비밀번호 로그인 (`email`, `password`) | 없음 |
| POST | `/api/auth/refresh` | 토큰 재발급 | Refresh Token 쿠키 |
| POST | `/api/auth/logout` | 로그아웃 | Refresh Token 쿠키 |
| GET | `/api/auth/kakao/login` | 카카오 로그인 화면으로 이동 | 없음 |
| GET | `/api/auth/kakao/callback` | 카카오에서 돌아오는 주소 | state 쿠키 |
| GET | `/api/members/me` | 내 정보 | Access Token |
| GET | `/api/admin/members?page=0&size=20` | 회원 목록 | Access Token (ADMIN) |

- 로그인에 성공하면 Access Token(30분)은 응답 본문으로, Refresh Token(14일)은 `refresh_token` 쿠키로 받는다.
- Access Token은 `Authorization: Bearer <토큰>` 헤더로 보낸다.
- 에러 응답은 `{ "code", "message", "fieldErrors" }` 형식이다. 클라이언트는 `code`로 분기한다.
- 가입한 회원은 모두 `USER`다. 관리자를 만드는 API는 없으므로 DB의 `member.role`을 `ADMIN`으로 바꾼 뒤 다시 로그인한다.

## 주요 설계 결정

| 결정 | 이유 |
|---|---|
| 로그인 실패는 이유와 상관없이 같은 401, 없는 이메일도 해시 비교 | 응답 내용과 시간으로 가입 여부를 알 수 없게 한다 |
| Refresh Token은 해시로 저장하고 재발급 때마다 교체 | 저장소가 유출돼도 바로 쓸 수 없고, 이미 쓴 토큰은 다시 쓸 수 없다 |
| 교체된 토큰이 다시 오면 그 로그인에서 나온 토큰을 모두 폐기 | 탈취를 의심할 수 있는 신호다 |
| Refresh Token은 HttpOnly, SameSite=Strict 쿠키 | JavaScript가 읽지 못하게 하고 다른 사이트의 요청에는 싣지 않는다 |
| 로그인 시도는 (이메일, IP)와 IP 기준으로 제한 (15분에 5회, 20회) | 비밀번호 대입을 늦추되 남이 내 계정을 잠그기 어렵게 한다 |
| 카카오 로그인에 state와 nonce 사용, ID Token의 서명·`iss`·`aud`·`exp` 검증 | 위조된 콜백, 다른 앱용 토큰, 토큰 재사용을 막는다 |
| 카카오 계정은 `(provider, provider_id)`로 식별, 이메일로 자동 연결하지 않음 | 이메일이 같다는 이유로 남의 계정에 들어가는 것을 막는다 |

## 설정 파일 구분

| 파일 | 내용 | Git |
|---|---|---|
| `application.yml` | 모든 환경 공통 설정 | 포함 |
| `application-local.yml` | 내 PC 전용 값(DB 비밀번호, JWT 키, 카카오 키) | 제외 |
| `application-local.yml.example` | 위 파일의 견본(값 없음) | 포함 |
| `.env` | MySQL 컨테이너 계정 | 제외 |
| `.env.example` | 위 파일의 견본(값 없음) | 포함 |

`jwt.secret`은 Base64로 32바이트 이상이어야 한다(예: `openssl rand -base64 48`).
