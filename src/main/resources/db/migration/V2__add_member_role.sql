-- 권한(Role). 기존 회원은 모두 일반 회원(USER)이 된다.
-- 관리자(ADMIN)는 API 로 만들 수 없고 DB 에서 직접 지정한다. (가입 API 로 권한을 정할 수 있으면 누구나 관리자가 된다)
ALTER TABLE member
    ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'USER';
