CREATE TABLE member (
    id         BIGINT       NOT NULL AUTO_INCREMENT,
    email      VARCHAR(255) NOT NULL,
    -- BCrypt 해시는 60자. 알고리즘을 바꿀 여지를 두어 100자로 잡는다.
    password   VARCHAR(100) NOT NULL,
    nickname   VARCHAR(20)  NOT NULL,
    created_at DATETIME(6)  NOT NULL,
    PRIMARY KEY (id),
    -- 이메일 중복 방지의 최종 방어선. 애플리케이션 검사만으로는 동시 요청을 막지 못한다.
    CONSTRAINT uk_member_email UNIQUE (email)
) ENGINE = InnoDB
  DEFAULT CHARSET = utf8mb4;
