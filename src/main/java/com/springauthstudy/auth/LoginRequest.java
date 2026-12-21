package com.springauthstudy.auth;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.nio.charset.StandardCharsets;

/**
 * 로그인 요청. 가입 때와 달리 이메일 형식이나 비밀번호 최소 길이는 검사하지 않는다.
 * 규칙을 알려 주는 검증 메시지가 곧 계정 정보를 추측하는 단서가 되기 때문이다.
 */
public record LoginRequest(

        @NotBlank(message = "이메일을 입력해 주세요.")
        @Size(max = 255, message = "이메일은 255자 이하여야 합니다.")
        String email,

        @NotBlank(message = "비밀번호를 입력해 주세요.")
        @Size(max = 72, message = "비밀번호가 너무 깁니다.")
        String password
) {

    /** BCrypt 의 72바이트 한계. 가입 때 막았으므로 이보다 긴 비밀번호는 맞을 수가 없다. */
    @AssertTrue(message = "비밀번호가 너무 깁니다.")
    boolean isPasswordWithinBcryptLimit() {
        return password == null || password.getBytes(StandardCharsets.UTF_8).length <= 72;
    }

    @Override
    public String toString() {
        return "LoginRequest[email=" + email + ", password=****]";
    }
}
