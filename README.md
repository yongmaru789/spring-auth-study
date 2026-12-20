# spring-auth-study

Spring Boot로 직접 구현하며 학습하는 인증/인가: 회원가입, 비밀번호 로그인, JWT(Access/Refresh Token), 카카오 소셜 로그인

## 기술 스택

- Java 21, Gradle(Wrapper), Spring Boot 4.0.11
- MySQL 8.4 (Docker), Redis (단계 5부터, Docker)

## 학습 로드맵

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

1. 설정 파일 만들기 (두 파일의 DB 계정 값은 서로 같아야 한다)
   ```bash
   cp .env.example .env
   cp src/main/resources/application-local.yml.example src/main/resources/application-local.yml
   ```
   두 파일의 `change-me` 값을 채운다. 둘 다 `.gitignore`에 포함되어 커밋되지 않는다.
2. Docker Desktop을 켠 뒤 MySQL 실행
   ```bash
   docker compose up -d
   ```
3. 테스트 (DB 불필요)
   ```bash
   ./gradlew test
   ```
4. 애플리케이션 실행 (`local` 프로필 자동 적용)
   ```bash
   ./gradlew bootRun
   ```

MySQL은 호스트 `3307` 포트로 열린다 (PC에 이미 설치된 MySQL의 3306과 겹치지 않도록).

## 설정 파일 구분

| 파일 | 내용 | Git |
|---|---|---|
| `application.yml` | 모든 환경 공통 설정 | 포함 |
| `application-local.yml` | 내 PC 전용 값(DB 비밀번호, 이후 JWT 키, 카카오 키) | 제외 |
| `application-local.yml.example` | 위 파일의 견본(값 없음) | 포함 |
