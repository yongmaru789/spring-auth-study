-- 소셜 로그인 회원은 이메일과 비밀번호가 없으므로 NULL 을 허용한다.
-- MySQL 의 UNIQUE 는 NULL 을 여러 개 허용하므로 uk_member_email 은 그대로 둔다.
ALTER TABLE member
    MODIFY email VARCHAR(255) NULL,
    MODIFY password VARCHAR(100) NULL,
    ADD COLUMN provider VARCHAR(20) NOT NULL DEFAULT 'LOCAL',
    ADD COLUMN provider_id VARCHAR(64) NULL,
    ADD CONSTRAINT uk_member_provider UNIQUE (provider, provider_id);
