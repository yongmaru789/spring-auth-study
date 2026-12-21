package com.springauthstudy.member;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.nio.charset.StandardCharsets;

public record SignupRequest(

        @NotBlank(message = "이메일을 입력해 주세요.")
        @Email(message = "이메일 형식이 올바르지 않습니다.")
        @Size(max = 255, message = "이메일은 255자 이하여야 합니다.")
        String email,

        @NotBlank(message = "비밀번호를 입력해 주세요.")
        @Size(min = 8, max = 72, message = "비밀번호는 8자 이상 72자 이하여야 합니다.")
        String password,

        @NotBlank(message = "닉네임을 입력해 주세요.")
        @Size(max = 20, message = "닉네임은 20자 이하여야 합니다.")
        String nickname
) {

    /**
     * BCrypt 는 입력의 앞 72바이트만 해시에 쓴다. 한글은 글자당 3바이트라 24자만 넘어도 뒤쪽이
     * 해시에 반영되지 않으므로, 글자 수(@Size)와 별개로 바이트 수도 막는다.
     */
    @AssertTrue(message = "비밀번호가 너무 깁니다. (영문 기준 72자, 한글은 24자 이내)")
    boolean isPasswordWithinBcryptLimit() {
        return password == null || password.getBytes(StandardCharsets.UTF_8).length <= 72;
    }

    /** record 기본 toString 은 모든 필드를 찍는다. 로그에 비밀번호가 남지 않게 가린다. */
    @Override
    public String toString() {
        return "SignupRequest[email=" + email + ", password=****, nickname=" + nickname + "]";
    }
}
