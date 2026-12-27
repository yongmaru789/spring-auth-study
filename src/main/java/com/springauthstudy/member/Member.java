package com.springauthstudy.member;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.LocalDateTime;
import org.hibernate.annotations.CreationTimestamp;

@Entity
@Table(name = "member")
public class Member {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    /** 소셜 로그인 회원은 null. */
    @Column(length = 255, unique = true)
    private String email;

    /** 원문이 아니라 BCrypt 해시만 저장한다. */
    @Column(length = 100)
    private String password;

    @Column(nullable = false, length = 20)
    private String nickname;

    /** 순서(ORDINAL)가 아니라 이름으로 저장한다. enum 중간에 값을 끼워 넣어도 기존 데이터가 어긋나지 않는다. */
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Role role;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private AuthProvider provider;

    /** 제공자가 준 회원 번호. LOCAL 회원은 null. */
    @Column(length = 64)
    private String providerId;

    @CreationTimestamp
    @Column(nullable = false, updatable = false)
    private LocalDateTime createdAt;

    /** JPA 전용 기본 생성자. 외부에서는 create() 로만 만들게 막아 둔다. */
    protected Member() {
    }

    private Member(AuthProvider provider, String providerId, String email, String password, String nickname) {
        this.provider = provider;
        this.providerId = providerId;
        this.email = email;
        this.password = password;
        this.nickname = nickname;
        // 가입 시 권한은 항상 USER. 요청 값으로 정하지 않는다.
        this.role = Role.USER;
    }

    public static Member create(String email, String encodedPassword, String nickname) {
        return new Member(AuthProvider.LOCAL, null, email, encodedPassword, nickname);
    }

    /** 카카오 회원. 이메일이 같아도 기존 회원과 합치지 않으므로 이메일을 저장하지 않는다. */
    public static Member createKakao(String providerId, String nickname) {
        return new Member(AuthProvider.KAKAO, providerId, null, null, nickname);
    }

    public Long getId() {
        return id;
    }

    public String getEmail() {
        return email;
    }

    public String getPassword() {
        return password;
    }

    public String getNickname() {
        return nickname;
    }

    public Role getRole() {
        return role;
    }

    public AuthProvider getProvider() {
        return provider;
    }

    public String getProviderId() {
        return providerId;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }
}
