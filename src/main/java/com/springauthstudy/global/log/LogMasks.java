package com.springauthstudy.global.log;

/** 로그에 남기는 값을 가린다. */
public final class LogMasks {

    private LogMasks() {
    }

    /**
     * user@example.com -> us***@example.com.
     * 로그인 요청의 이메일은 형식 검사를 하지 않은 입력이라, 줄바꿈을 넣어 가짜 로그 줄을 만들 수 있다.
     * 제어 문자를 먼저 없앤다.
     */
    public static String email(String email) {
        String safe = email.replaceAll("[\\p{C}\\p{Zl}\\p{Zp}]", "?");
        int at = safe.lastIndexOf('@');
        String local = at < 0 ? safe : safe.substring(0, at);
        String domain = at < 0 ? "" : safe.substring(at);
        return local.substring(0, Math.min(2, local.length())) + "***" + domain;
    }
}
